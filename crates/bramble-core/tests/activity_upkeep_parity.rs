//! Which rows the activity log keeps (audit A13c) against what the extension's own code produced
//! (`fixtures/extension-activity-upkeep.jsonl`, `bun run mobile:parity`). The `record` block is
//! `entriesAfterRecord`: the log after one more row, as `accountId hash`, sorted. The `merge`
//! block is `mergeReconciledHistory`; the cases that read no status are replayed here through
//! `ActivityLog::merge` (the rest need the reverted-leg read, A13b): the rows returned, and the
//! whole log after.

use crate::portfolio_support::Memory;
use serde_json::Value;
use starknet_wallet_core::activity::feed::typed;
use starknet_wallet_core::activity::store::Entry;
use starknet_wallet_core::activity::ActivityLog;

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

#[test]
fn a_merge_keeps_the_extensions_rows() {
    let mut replayed = 0;
    for case in lines("merge") {
        if !case["statusRead"].as_array().unwrap().is_empty() {
            continue;
        }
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
        let merged: Vec<String> = log
            .merge(scope, &typed_rows, 1)
            .iter()
            .map(|e| {
                format!(
                    "{} {}",
                    e.hash,
                    starknet_wallet_core::activity::store::status_text(e.status)
                )
            })
            .collect();
        assert_eq!(merged, strings(&case["merged"]), "{name}: merged");
        let mut all = rows;
        all.extend(on_chain);
        let kept = whole_log(&mut log, &scopes_of(&all), true);
        assert_eq!(kept, strings(&case["kept"]), "{name}: kept");
        replayed += 1;
    }
    assert!(replayed >= 3);
}
