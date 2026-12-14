//! What a confirmed gasless transaction actually charged (audit A21) against what the extension's
//! own code produced (`fixtures/extension-gasless-charged.jsonl`, `bun run mobile:parity`). Every
//! block runs through the core's real code:
//!
//! - `fee`: `charged_gasless_fee` over the same events;
//! - `receiptEvents`: `send::receipt_events` over the same node reply;
//! - `wants`, `summary`: `wants_charged_fee` and `charged_gasless_summary`;
//! - `read`: `charged_fee_for` with Bramble's pinned forwarder and token decimals, for each row
//!   whose receipt the stub reader returns;
//! - `merge`: `merge_charged_fee`, beside the observation's own `monotonic` status;
//! - `reconcile`: the seeded rows in a wallet's log, refreshed through `WalletCore`'s
//!   `refresh_activity` plans (and `activity_fee_backfill` on the slow pass) over a canned node.
//!
//! Where the core reads differently, the case says so and asserts what the core does: one
//! receipt read serves the fee and the charge, so a backfilled row's status is read too and "no
//! reader" is a failed read; the stub reader's map is keyed by exact hash text, where the core
//! asks a node for the row's own hash and checks the reply's hash as a felt; and the outcome the
//! extension discards for a negative `notFoundCount` cannot be built (the core's count is a
//! `u32` only an observation writes). The `knownExtensionBug` line's `feePaid` is the relayer's
//! and is not copied.

use serde_json::{json, Value};
use starknet_wallet_core::activity::charged_fee::{
    charged_fee_for, charged_gasless_fee, charged_gasless_summary, merge_charged_fee,
    wants_charged_fee, ChargedFee,
};
use starknet_wallet_core::activity::store::{monotonic, parse_status, status_text, Entry};
use starknet_wallet_core::send::judge;
use starknet_wallet_core::send::receipt_events::{receipt_events, ReceiptEvent};
use starknet_wallet_core::send::u256::U256;
use starknet_wallet_core::{felt, NetworkId};

fn cases(block: &str) -> Vec<Value> {
    let found: Vec<Value> = include_str!("fixtures/extension-gasless-charged.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|case| case["block"] == block)
        .collect();
    assert!(!found.is_empty(), "no {block} cases");
    found
}

fn name(case: &Value) -> &str {
    case["name"].as_str().unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn events(value: &Value) -> Vec<ReceiptEvent> {
    serde_json::from_value(value.clone()).unwrap()
}

fn entry(value: &Value) -> Entry {
    serde_json::from_value(value.clone()).unwrap()
}

fn answer(reply: &Value) -> Option<judge::Answer> {
    let mut body = reply.clone();
    body["jsonrpc"] = "2.0".into();
    body["id"] = 1.into();
    judge::answer(&body.to_string(), 1)
}

/// Bramble's `chargedFeeFor` inputs for a row: its network's pinned forwarder and the wallet's
/// own token decimals.
fn charged_for(row: &Entry, found: &[ReceiptEvent]) -> Option<ChargedFee> {
    let network = NetworkId::from_catalog_id(&row.network_id).unwrap();
    let forwarder = bramble_core::gasless::route_forwarder(network);
    charged_fee_for(row, found, forwarder.as_deref(), |address| {
        bramble_core::gasless::known_token_decimals(network, address)
    })
}

#[test]
fn the_charge_is_what_charged_gasless_fee_proves() {
    for case in cases("fee") {
        let charged = charged_gasless_fee(
            text(&case["account"]),
            text(&case["cap"]),
            &events(&case["events"]),
            text(&case["forwarder"]),
            text(&case["gasToken"]),
        );
        let expected = case["charged"].as_str().map(str::to_string);
        assert_eq!(charged.map(U256::to_decimal), expected, "{}", name(&case));
    }
}

#[test]
fn receipt_events_are_what_get_transaction_events_reads() {
    for case in cases("receiptEvents") {
        let hash = felt::parse(text(&case["hash"])).unwrap();
        let read = receipt_events(answer(&case["reply"]).as_ref(), &hash);
        let read = read.map_or(Value::Null, |list| serde_json::to_value(list).unwrap());
        assert_eq!(read, case["events"], "{}", name(&case));
    }
}

#[test]
fn a_row_wants_its_charge_as_wants_charged_fee_says() {
    for case in cases("wants") {
        let status = parse_status(text(&case["status"])).unwrap();
        let wants = wants_charged_fee(&entry(&case["row"]), status);
        assert_eq!(Value::Bool(wants), case["wants"], "{}", name(&case));
    }
}

#[test]
fn the_summary_is_rewritten_as_charged_gasless_summary_does() {
    for case in cases("summary") {
        let signed = &case["signed"];
        let charged = U256::from_decimal(text(&case["charged"])).unwrap();
        let rewritten = charged_gasless_summary(
            text(&case["summary"]),
            text(&signed["amount"]),
            u8::try_from(signed["decimals"].as_u64().unwrap()).unwrap(),
            text(&signed["token"]),
            &charged,
        );
        let expected = case["rewritten"].as_str().map(str::to_string);
        assert_eq!(rewritten, expected, "{}", name(&case));
    }
}

#[test]
fn a_read_receipt_settles_its_row_as_charged_gasless_fees_does() {
    for case in cases("read") {
        let mut outcomes = serde_json::Map::new();
        // "throws" and "absent" find no receipt; the core's own read is the plan's (see
        // `reconcile`). The stub's map is keyed by exact text, so a padded spelling of the hash
        // finds nothing there; the core never keys a map by it.
        if let Some(found) = case["reader"].get("events") {
            for row in case["rows"].as_array().unwrap().iter().map(entry) {
                let Some(list) = found.get(&row.hash) else {
                    continue;
                };
                let outcome = match charged_for(&row, &events(list)) {
                    Some(fee) => json!({
                        "chargedFee": {"amount": fee.amount, "summary": fee.summary},
                        "chargedFeeRead": true,
                    }),
                    None => json!({"chargedFeeRead": true}),
                };
                outcomes.insert(row.hash.clone(), outcome);
            }
        }
        assert_eq!(Value::Object(outcomes), case["outcomes"], "{}", name(&case));
    }
}

#[test]
fn an_outcome_merges_as_apply_outcome_does() {
    for case in cases("merge") {
        let (row, outcome) = (entry(&case["row"]), &case["outcome"]);
        if outcome.get("notFoundCount").is_some() {
            // The extension discards an outcome that would not revalidate, charge and all; the
            // core's count is a `u32` only an observation writes, so no such outcome exists.
            assert_eq!(entry(&case["after"]), row, "{}", name(&case));
            continue;
        }
        let charged = outcome.get("chargedFee").map(|fee| ChargedFee {
            amount: text(&fee["amount"]).into(),
            summary: text(&fee["summary"]).into(),
        });
        let mut merged = row.clone();
        merge_charged_fee(
            &mut merged,
            charged.as_ref(),
            outcome["chargedFeeRead"] == true,
        );
        let status = monotonic(
            parse_status(&row.status).unwrap(),
            parse_status(text(&outcome["status"])).unwrap(),
        );
        merged.status = status_text(status).into();
        assert_eq!(merged, entry(&case["after"]), "{}", name(&case));
    }
}

#[cfg(feature = "testing")]
mod reconcile {
    use super::*;
    use crate::send_support::{oz_id, rpc_parts, rpc_reply, wallet, NOW};
    use bramble_core::{SendStep, StepReply, WalletCore};
    use starknet_wallet_core::activity::observation::{is_observed, is_observed_at, Tier};
    use std::collections::BTreeSet;
    use std::path::Path;
    use std::sync::Arc;

    fn canonical(hash: &str) -> String {
        felt::canonical(&felt::parse(hash).unwrap())
    }

    fn hashes(reads: &Value) -> BTreeSet<String> {
        reads
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|read| read.as_array().unwrap())
            .map(|hash| canonical(text(hash)))
            .collect()
    }

    fn status_reply(status: &str) -> Value {
        let (finality, execution) = match status {
            "accepted" => ("ACCEPTED_ON_L2", "SUCCEEDED"),
            "reverted" => ("ACCEPTED_ON_L2", "REVERTED"),
            "preconfirmed" => ("PRE_CONFIRMED", "SUCCEEDED"),
            _ => ("RECEIVED", "SUCCEEDED"),
        };
        json!({"result": {"finality_status": finality, "execution_status": execution}})
    }

    /// The receipt the node gives for `hash` in `pass`: the reader's events and the pass's
    /// receipt fee in one receipt, as the core reads both from one.
    fn receipt_reply(pass: &Value, hash: &str) -> Option<Value> {
        let found = pass["reader"].get("events")?;
        let Some(list) = found.get(hash) else {
            return Some(json!({"error": {"code": 29, "message": "Transaction hash not found"}}));
        };
        let wire: Vec<Value> = events(list)
            .into_iter()
            .map(|e| json!({"from_address": e.from_address, "keys": e.keys, "data": e.data}))
            .collect();
        let mut receipt = json!({
            "transaction_hash": hash, "execution_status": "SUCCEEDED",
            "finality_status": "ACCEPTED_ON_L2", "events": wire,
        });
        if let Some(fee) = pass.get("receiptFee") {
            receipt["actual_fee"] = fee.clone();
        }
        Some(json!({ "result": receipt }))
    }

    /// One `refresh_activity` plan for `hash`, run to its end; the methods it read.
    fn refresh(core: &Arc<WalletCore>, scope: &str, hash: &str, pass: &Value) -> Vec<String> {
        let plan = core
            .clone()
            .refresh_activity(scope.into(), hash.into())
            .unwrap();
        let mut step = plan.advance(StepReply::Start).unwrap();
        let mut methods = Vec::new();
        loop {
            step = match &step {
                SendStep::Rpc { .. } => {
                    let (id, method, ..) = rpc_parts(&step);
                    let reply = if method == "starknet_getTransactionStatus" {
                        Some(status_reply(text(&pass["status"])))
                    } else {
                        assert_eq!(method, "starknet_getTransactionReceipt");
                        // "throws" fails the read; with no events reader ("absent") the core
                        // still reads its receipt, so that pass fails the read too.
                        receipt_reply(pass, hash)
                    };
                    methods.push(method);
                    let reply = match reply {
                        Some(reply) => rpc_reply(id, &reply),
                        None => StepReply::TransportFailure { id, now_ms: NOW },
                    };
                    plan.advance(reply).unwrap()
                }
                SendStep::Wait { .. } => plan.advance(StepReply::WaitElapsed).unwrap(),
                SendStep::Finished { .. } => return methods,
                other => panic!("unexpected step {other:?}"),
            };
        }
    }

    fn stored(dir: &Path, scope: &str) -> Vec<Entry> {
        let file: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("activity.v1.json")).unwrap())
                .unwrap();
        file["scopes"][scope]
            .as_array()
            .unwrap()
            .iter()
            .map(entry)
            .collect()
    }

    #[test]
    fn reconciliation_reads_and_stores_the_charge_as_reconcile_scope_does() {
        for case in cases("reconcile") {
            let (dir, core) = wallet();
            core.add_regular_account(NetworkId::Mainnet).unwrap();
            let scope = oz_id(&core, NetworkId::Mainnet, 1);
            let rows = case["rows"].as_array().unwrap();
            assert!(rows.iter().all(|row| row["accountId"] == scope.as_str()));
            let mut scopes = serde_json::Map::new();
            scopes.insert(scope.clone(), json!(rows));
            let file = json!({"version": 1, "scopes": scopes});
            std::fs::write(dir.path().join("activity.v1.json"), file.to_string()).unwrap();
            for pass in case["passes"].as_array().unwrap() {
                let now = pass["now"].as_u64().unwrap();
                let slow = pass["slow"] == true;
                let due: Vec<String> = stored(dir.path(), &scope)
                    .into_iter()
                    .filter(|e| {
                        let (status, final_) = (
                            parse_status(&e.status).unwrap(),
                            e.finalized_on_l1 == Some(true),
                        );
                        e.relay.is_none()
                            && if slow {
                                is_observed(status, final_, e.submitted_at, now)
                            } else {
                                is_observed_at(status, final_, e.submitted_at, Tier::Fast, now)
                            }
                    })
                    .map(|e| e.hash)
                    .collect();
                let due_set: BTreeSet<String> = due.iter().map(|h| canonical(h)).collect();
                assert_eq!(
                    due_set,
                    hashes(&pass["statusReads"]),
                    "{}: due",
                    name(&case)
                );
                let backfill = if slow {
                    core.activity_fee_backfill(scope.clone(), now).unwrap()
                } else {
                    Vec::new()
                };
                let mut receipts = BTreeSet::new();
                for hash in due.iter().chain(&backfill) {
                    // The core reads a backfilled row's status before its receipt, which the
                    // extension skips; the row is settled, so the read changes nothing.
                    let methods = refresh(&core, &scope, hash, pass);
                    if methods
                        .iter()
                        .any(|m| m == "starknet_getTransactionReceipt")
                    {
                        receipts.insert(canonical(hash));
                    }
                }
                if pass["reader"] != "absent" {
                    let mut asked = hashes(&pass["eventReads"]);
                    asked.extend(hashes(&pass["feeReads"]));
                    assert_eq!(receipts, asked, "{}: receipt reads", name(&case));
                }
                let mut expected: Vec<Entry> = pass["after"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(entry)
                    .collect();
                if case.get("knownExtensionBug").is_some() {
                    // knownExtensionBug: the extension stores the receipt's fee on a gasless row
                    // its slow pass backfilled for the charge. That STRK is the relayer's; the
                    // core's `wants_fee` never gives a `userFee` row a `feePaid`.
                    for row in &mut expected {
                        assert!(row.fee_paid.take().is_some(), "{}", name(&case));
                    }
                }
                assert_eq!(stored(dir.path(), &scope), expected, "{}", name(&case));
            }
        }
    }
}
