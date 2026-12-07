//! When a transaction the node no longer finds is declared rejected (audit A2), against the
//! extension's `reconciledOutcome` (`extension-transactions-observation.json`'s `notFound`, see
//! `fixtures/README.md`): each step stores the row as the extension held it and folds one status
//! report into it through `ActivityLog::observe`.

use crate::portfolio_support::Memory;

use serde_json::{json, Value};
use starknet_wallet_core::activity::store::{self, Entry};
use starknet_wallet_core::activity::ActivityLog;
use starknet_wallet_core::felt;
use starknet_wallet_core::send::judge::{Observation, TxStatus};

const SCOPE: &str = "SN_SEPOLIA:0x1";

fn not_found() -> Value {
    let path = format!(
        "{}/tests/fixtures/extension-transactions-observation.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let whole: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    whole["observation"]["notFound"].clone()
}

#[test]
fn not_found_sequences_match_reconciled_outcome() {
    let fixture = not_found();
    assert_eq!(
        fixture["columns"],
        json!([
            "status",
            "seenOnChain",
            "notFoundCount",
            "found",
            "seen",
            "reportStatus",
            "outcomeStatus",
            "outcomeNotFoundCount",
            "outcomeSeenOnChain",
            "outcomeFailureNotice"
        ])
    );
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for case in cases {
        for step in case["steps"].as_array().unwrap() {
            let label = format!("{}: {step}", case["name"]);
            let mut row = json!({
                "accountId": SCOPE,
                "hash": "0xabc",
                "kind": "transfer",
                "networkId": "SN_SEPOLIA",
                "status": step[0],
                "submittedAt": 1_000,
                "summary": "Send 1.5 STRK to 0x1…0x1",
            });
            if !step[1].is_null() {
                row["seenOnChain"] = step[1].clone();
            }
            if !step[2].is_null() {
                row["notFoundCount"] = step[2].clone();
            }
            let entry: Entry = serde_json::from_value(row).unwrap();
            let storage = Memory::default();
            let mut log = ActivityLog::new(&storage);
            assert!(log.record(entry), "{label}");
            let observation = if step[3] == true {
                let status = store::parse_status(step[5].as_str().unwrap()).unwrap();
                Observation::Found {
                    status,
                    accepted_finality: status == TxStatus::Accepted,
                    finalized_on_l1: false,
                    seen: step[4] == true,
                }
            } else {
                Observation::NotFound
            };
            let hash = felt::parse("0xabc").unwrap();
            let expected = store::parse_status(step[6].as_str().unwrap());
            assert_eq!(log.observe(SCOPE, &hash, observation), expected, "{label}");
            let after = log.list(SCOPE).remove(0);
            assert_eq!(Some(after.status.as_str()), step[6].as_str(), "{label}");
            assert_eq!(
                after.not_found_count.map(u64::from),
                step[7].as_u64(),
                "{label}"
            );
            // The extension's outcome carries the flag only when it changes; the stored row keeps it.
            let seen = step[1] == true || step[8] == true;
            assert_eq!(after.seen_on_chain, seen.then_some(true), "{label}");
            // Not checked: `outcomeFailureNotice`. The extension owes a notice when a
            // preconfirmed row is rejected (`withNotice`); `observe` sets none (see the README).
        }
    }
}
