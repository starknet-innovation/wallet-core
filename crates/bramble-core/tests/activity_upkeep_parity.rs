//! Which rows the activity log keeps (audit A13c) and a reverted chain leg (A13b), against what
//! the extension's own code produced (`fixtures/extension-activity-upkeep.jsonl`,
//! `bun run mobile:parity`). The `record` block is `entriesAfterRecord`: the log after one more
//! row, as `accountId hash`, sorted. The `merge` block is `mergeReconciledHistory`, replayed
//! through `ActivityBook::scan_apply`'s `PendingMerge`: the hashes it reads, the rows returned,
//! and the whole log after. Each status the extension's node answered becomes the JSON-RPC
//! reply that carries it; a failed read is no reply at all. One departure, asserted as one:
//! a full scope keeps the wallet's own rows before history's (audit M1).

use crate::portfolio_support::Memory;
use bramble_core::HISTORY_POLICY;
use serde_json::json;
use serde_json::Value;
use starknet_wallet_core::activity::feed::typed;
use starknet_wallet_core::activity::store::{status_text, Entry};
use starknet_wallet_core::activity::ActivityLog;
use starknet_wallet_core::history::activity_book::ActivityBook;
use starknet_wallet_core::rpc::Response;
use starknet_wallet_core::{felt, NetworkId};

fn lines(block: &str) -> Vec<Value> {
    include_str!("fixtures/extension-activity-upkeep.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|line| line["block"] == block)
        .collect()
}

fn entries(value: &Value) -> Vec<Entry> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|row| serde_json::from_value(row.clone()).unwrap())
        .collect()
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

/// Every row in every scope named, as the fixture spells it.
fn whole_log(log: &mut ActivityLog<'_>, scopes: &[String], with_status: bool) -> Vec<String> {
    let mut rows: Vec<String> = scopes
        .iter()
        .flat_map(|scope| log.list(scope))
        .map(|e| match with_status {
            true => format!("{} {} {}", e.account_id, e.hash, e.status),
            false => format!("{} {}", e.account_id, e.hash),
        })
        .collect();
    rows.sort();
    rows
}

fn scopes_of(rows: &[Entry]) -> Vec<String> {
    let mut scopes: Vec<String> = rows.iter().map(|e| e.account_id.clone()).collect();
    scopes.sort();
    scopes.dedup();
    scopes
}

/// The rows stored one by one: the core's log appends, the order the extension's store ignores.
fn seeded<'a>(storage: &'a Memory, rows: &[Entry], name: &str) -> ActivityLog<'a> {
    let mut log = ActivityLog::new(storage);
    for row in rows {
        assert!(log.record(row.clone()), "{name}: seeding {}", row.hash);
    }
    log
}

#[test]
fn a_record_keeps_the_extensions_rows() {
    let cases = lines("record");
    assert!(cases.len() >= 10);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let rows = entries(&case["log"]);
        let next: Entry = serde_json::from_value(case["next"].clone()).unwrap();
        let storage = Memory::default();
        let mut log = seeded(&storage, &rows, name);
        assert!(log.record(next.clone()), "{name}");
        let mut all = rows;
        all.push(next);
        let kept = whole_log(&mut log, &scopes_of(&all), false);
        assert_eq!(kept, strings(&case["kept"]), "{name}");
    }
}

/// The reply a node gives for `status`, answering request `id`.
fn status_reply(id: u64, status: &str) -> String {
    let execution = if status == "reverted" {
        "REVERTED"
    } else {
        "SUCCEEDED"
    };
    json!({
        "id": id,
        "jsonrpc": "2.0",
        "result": { "execution_status": execution, "finality_status": "ACCEPTED_ON_L2" },
    })
    .to_string()
}

#[test]
fn a_merge_reads_and_keeps_the_extensions_rows() {
    // Departure (audit M1): the core keeps the wallet's own rows before discovered ones, so a
    // full scope of them sheds the two history rows the extension keeps in their place.
    const DEPARTURE_CASE: &str = "a full scope keeps its owed row when history adds";
    let mut departed = 0;
    let cases = lines("merge");
    assert!(cases.len() >= 8);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let scope = case["scope"].as_str().unwrap();
        let rows: Vec<Entry> = case["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(entries)
            .collect();
        let on_chain = entries(&case["onChain"]);
        let storage = Memory::default();
        let mut log = seeded(&storage, &rows, name);
        let typed_rows: Vec<_> = on_chain.iter().map(|e| typed(e).unwrap()).collect();
        let book = ActivityBook::new(HISTORY_POLICY);
        let pending = book.scan_apply(&mut log, scope.into(), NetworkId::Mainnet, typed_rows, 1.0);
        let requests = pending.requests();
        let read: Vec<String> = requests
            .iter()
            .map(|r| {
                let body: Value = serde_json::from_str(&r.body).unwrap();
                assert_eq!(body["method"], "starknet_getTransactionStatus", "{name}");
                body["params"]["transaction_hash"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        let expected: Vec<String> = strings(&case["statusRead"])
            .iter()
            .map(|h| felt::canonical(&felt::parse(h).unwrap()))
            .collect();
        assert_eq!(read, expected, "{name}: statusRead");
        let replies: Vec<Response> = match case["statuses"].as_object() {
            None => Vec::new(),
            Some(statuses) => requests
                .iter()
                .zip(&strings(&case["statusRead"]))
                .filter_map(|(request, hash)| {
                    let status = statuses.get(hash)?.as_str()?;
                    Some(Response {
                        id: request.id,
                        body: status_reply(request.id, status),
                    })
                })
                .collect(),
        };
        let merged: Vec<String> = pending
            .finish(&mut log, &replies)
            .entries
            .iter()
            .map(|e| format!("{} {}", e.hash, status_text(e.status)))
            .collect();
        assert_eq!(merged, strings(&case["merged"]), "{name}: merged");
        let want = if name == DEPARTURE_CASE {
            departed += 1;
            assert!(rows.iter().all(|e| e.origin.as_deref() == Some("wallet")));
            assert!(on_chain.iter().all(|e| e.origin.is_none()));
            let mut own: Vec<String> = rows
                .iter()
                .map(|e| format!("{} {} {}", e.account_id, e.hash, e.status))
                .collect();
            own.sort();
            own
        } else {
            strings(&case["kept"])
        };
        let mut all = rows;
        all.extend(on_chain);
        let kept = whole_log(&mut log, &scopes_of(&all), true);
        assert_eq!(kept, want, "{name}: kept");
    }
    assert_eq!(
        departed, 1,
        "the wallet-rows-first departure is the one recorded"
    );
}

#[test]
fn a_reply_to_another_request_reverts_nothing() {
    let case = lines("merge").into_iter().next().unwrap();
    let on_chain = entries(&case["onChain"]);
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    let typed_rows: Vec<_> = on_chain.iter().map(|e| typed(e).unwrap()).collect();
    let scope = case["scope"].as_str().unwrap();
    let book = ActivityBook::new(HISTORY_POLICY);
    let pending = book.scan_apply(&mut log, scope.into(), NetworkId::Mainnet, typed_rows, 1.0);
    assert_eq!(pending.requests().len(), 1);
    // Answers id 1's hash under id 2, and id 1 with a body for id 2.
    let replies = [
        Response {
            id: 2,
            body: status_reply(2, "reverted"),
        },
        Response {
            id: 1,
            body: status_reply(2, "reverted"),
        },
    ];
    let view = pending.finish(&mut log, &replies);
    assert!(view
        .entries
        .iter()
        .all(|e| status_text(e.status) == "accepted"));
}

// The first merge case's outgoing leg, its hash already stored as `stored`.
fn reads_with_stored(stored: Entry) -> Vec<starknet_wallet_core::rpc::Request> {
    let case = lines("merge").into_iter().next().unwrap();
    let scope = case["scope"].as_str().unwrap();
    let storage = Memory::default();
    let mut log = seeded(&storage, &[stored], "seed");
    let typed_rows: Vec<_> = entries(&case["onChain"])
        .iter()
        .map(|e| typed(e).unwrap())
        .collect();
    let book = ActivityBook::new(HISTORY_POLICY);
    book.scan_apply(&mut log, scope.into(), NetworkId::Mainnet, typed_rows, 1.0)
        .requests()
}

#[test]
fn a_status_read_is_optional_and_a_planted_row_is_not_known() {
    let case = lines("merge").into_iter().next().unwrap();
    let leg: Entry = serde_json::from_value(case["onChain"][0].clone()).unwrap();
    assert_eq!(leg.direction.as_deref(), Some("out"));
    // A discovered zero-amount transfer is planted (audit #163): dropped before the merge, so
    // its hash does not spare the new leg its read.
    let planted = Entry {
        amount: Some("0".into()),
        ..leg.clone()
    };
    let reads = reads_with_stored(planted);
    assert_eq!(reads.len(), 1);
    assert!(
        reads.iter().all(|r| r.optional),
        "a failed read never fails the batch"
    );
    assert!(
        reads_with_stored(leg).is_empty(),
        "a stored real row is known"
    );
}
