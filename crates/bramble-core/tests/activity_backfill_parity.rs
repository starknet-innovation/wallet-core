//! The slow pass's receipt-fee backfill (audit A13) against what the extension's own code
//! produced (`fixtures/extension-activity-backfill.jsonl`, `bun run mobile:parity`). Each line
//! stores rows in one scope and runs the extension's slow reconciliation with a status read that
//! answers nothing: `statusRead` is what `isObserved` makes due, `backfill` the rows whose
//! receipt fee was read beside them. `ActivityLog::fee_backfill` must name the same rows, in
//! order, and `activity_needs_observation`'s rule the same due rows.

use crate::portfolio_support::Memory;
use serde_json::Value;
use starknet_wallet_core::activity::observation::is_observed;
use starknet_wallet_core::activity::store::{parse_status, Entry};
use starknet_wallet_core::activity::ActivityLog;
use starknet_wallet_core::felt;

fn rows() -> Vec<Value> {
    let rows: Vec<Value> = include_str!("fixtures/extension-activity-backfill.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(rows.iter().all(|row| row["block"] == "backfill"));
    rows
}

fn hashes(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|h| felt::canonical(&felt::parse(h.as_str().unwrap()).unwrap()))
        .collect()
}

#[test]
fn fee_backfill_names_the_extensions_rows() {
    for case in rows() {
        let name = case["name"].as_str().unwrap();
        let now = case["nowMs"].as_u64().unwrap();
        let storage = Memory::default();
        let mut log = ActivityLog::new(&storage);
        let entries: Vec<Entry> = case["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| serde_json::from_value(row.clone()).unwrap())
            .collect();
        let scope = entries[0].account_id.clone();
        // The extension stores newest first; the core's log appends.
        for entry in entries.iter().rev() {
            assert!(log.record(entry.clone()), "{name}: {}", entry.hash);
        }
        let due: Vec<String> = entries
            .iter()
            .filter(|e| {
                is_observed(
                    parse_status(&e.status).unwrap(),
                    e.finalized_on_l1 == Some(true),
                    e.submitted_at,
                    now,
                )
            })
            .map(|e| felt::canonical(&felt::parse(&e.hash).unwrap()))
            .collect();
        assert_eq!(due, hashes(&case["statusRead"]), "{name}: due");
        let ours: Vec<String> = log
            .fee_backfill(&scope, now)
            .iter()
            .map(|h| felt::canonical(&felt::parse(h).unwrap()))
            .collect();
        assert_eq!(ours, hashes(&case["backfill"]), "{name}: backfill");
    }
}
