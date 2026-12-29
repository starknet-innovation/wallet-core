//! The journal row's life: filed under the message hash, never observed, guarding until its
//! deadline, settled into one transaction row.

use super::*;
use crate::activity::feed::{stored, typed};
use crate::activity::store::{Entry, ACTIVITY_FILE};
use crate::host::testing::Memory;
use crate::send::judge::{Observation, TxStatus};
use serde_json::{json, Value};

const SCOPE: &str = "SN_MAIN:0x5dccf9cfdcabb9e4ef45814bda1b056bb23063d0e9b64e5a845e9dfb3d23f10";
const MESSAGE: &str = "0x5f4b514c262716a56a770a9ca110b68f17eb045f4b01d1d2cec8ebaf90a6f47";
const BEFORE: u64 = 1_790_000_600;

fn journal(relay: Value) -> Entry {
    serde_json::from_value(json!({
        "accountId": SCOPE,
        "hash": MESSAGE,
        "kind": "transfer",
        "networkId": "SN_MAIN",
        "origin": "wallet",
        "relay": relay,
        "status": "pending",
        "submittedAt": 1,
        "summary": "Send 1 ETH (network fee 0.001 USDC)",
    }))
    .unwrap()
}

fn live() -> Entry {
    journal(json!({"executeBefore": BEFORE, "nonce": "0x5"}))
}

fn felt_of(text: &str) -> Felt {
    felt::parse(text).unwrap()
}

#[test]
fn a_journal_row_guards_until_its_deadline_and_is_never_observed() {
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    assert!(log.record(live()));
    assert!(log.relay_pending(SCOPE, BEFORE - 1));
    assert!(!log.relay_pending(SCOPE, BEFORE));
    let missing = Observation::NotFound;
    for _ in 0..5 {
        assert_eq!(log.observe(SCOPE, &felt_of(MESSAGE), missing), None);
    }
    let row = &log.list(SCOPE)[0];
    assert_eq!(
        (row.status.as_str(), row.not_found_count),
        ("pending", None)
    );
}

#[test]
fn the_relays_answer_settles_the_journal_into_one_transaction_row() {
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    log.record(live());
    assert!(!log.settle_relay(SCOPE, &felt_of("0x1"), &felt_of("0x7a1ce5")));
    assert!(log.settle_relay(SCOPE, &felt_of(MESSAGE), &felt_of("0x7a1ce5")));
    let rows = log.list(SCOPE);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].hash.as_str(), rows[0].relay.is_none()),
        ("0x7a1ce5", true)
    );
    assert!(!log.relay_pending(SCOPE, 0));
    assert!(!log.settle_relay(SCOPE, &felt_of(MESSAGE), &felt_of("0x7a1ce5")));
    // Now an ordinary row: the status read reaches it.
    let found = Observation::Found {
        status: TxStatus::Accepted,
        accepted_finality: false,
        finalized_on_l1: false,
        seen: true,
    };
    assert_eq!(
        log.observe(SCOPE, &felt_of("0x7a1ce5"), found),
        Some(TxStatus::Accepted)
    );
}

/// A `Transfer` leg of the settled transaction, as a history read finds it on chain.
fn on_chain_leg(token: &str, address: &str, to: &str) -> Entry {
    serde_json::from_value(json!({
        "accountId": SCOPE,
        "amount": "1",
        "counterparty": to,
        "direction": "out",
        "hash": "0x7a1ce5",
        "kind": "transfer",
        "networkId": "SN_MAIN",
        "status": "accepted",
        "submittedAt": 2,
        "summary": format!("Sent 1 {token}"),
        "token": token,
        "tokenAddress": address,
    }))
    .unwrap()
}

/// The transaction can land, and a history read find it, before the relay's answer is read.
#[test]
fn settling_replaces_the_legs_history_found_first() {
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    assert!(log.record(live()));
    let legs = [
        on_chain_leg("ETH", "0x111", "0x333"),
        on_chain_leg("USDC", "0x222", "0x444"),
    ]
    .map(|leg| typed(&leg).unwrap());
    log.merge(SCOPE, &legs, 5);
    assert_eq!(log.list(SCOPE).len(), 3);

    assert!(log.settle_relay(SCOPE, &felt_of(MESSAGE), &felt_of("0x7a1ce5")));
    let rows = log.list(SCOPE);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].hash.as_str(), rows[0].origin.as_deref()),
        ("0x7a1ce5", Some("wallet"))
    );
    // A leg's `accepted` proves no outcome (a revert emits its fee leg too): a status read does.
    assert_eq!(rows[0].status, "pending");
    // The next read finds the legs again and adds none.
    assert_eq!(log.merge(SCOPE, &legs, 6).len(), 1);
}

/// A relay naming the hash of a transaction this wallet already recorded erases nothing of it.
#[test]
fn settling_never_removes_a_row_this_wallet_recorded() {
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    let mut earlier = on_chain_leg("ETH", "0x111", "0x333");
    earlier.origin = Some("wallet".into());
    earlier.summary = "Send 1 ETH".into();
    assert!(log.record(earlier.clone()));
    assert!(log.record(live()));
    assert!(log.settle_relay(SCOPE, &felt_of(MESSAGE), &felt_of("0x7a1ce5")));
    assert!(log.list(SCOPE).contains(&earlier));
}

#[test]
fn only_a_well_formed_relay_is_stored() {
    for relay in [
        json!({"executeBefore": BEFORE, "nonce": "0x05"}),
        json!({"executeBefore": BEFORE, "nonce": "5"}),
        json!({"executeBefore": -1, "nonce": "0x5"}),
        json!({"executeBefore": 9_007_199_254_740_992u64, "nonce": "0x5"}),
        json!({"executeBefore": BEFORE, "nonce": "0x5", "messageHash": MESSAGE}),
        json!({"nonce": "0x5"}),
    ] {
        let storage = Memory::default();
        let mut log = ActivityLog::new(&storage);
        assert!(!log.record(journal(relay.clone())), "{relay}");
    }
}

#[test]
fn an_unsettled_relay_refuses_transaction_statuses_on_both_write_paths() {
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    for status in ["preconfirmed", "accepted", "rejected", "reverted"] {
        let mut row = live();
        row.status = status.into();
        assert!(stored(&typed(&row).unwrap()).is_none());
        assert_eq!(log.record_if_absent(row.clone()), Some(false));
        assert!(!log.record(row));
        assert!(log.list(SCOPE).is_empty());
    }
    assert_eq!(log.record_if_absent(live()), Some(true));
}

#[test]
fn a_legacy_relay_keeps_its_guard_without_claiming_a_transaction_result() {
    use crate::host::Storage;
    let storage = Memory::default();
    let mut row = live();
    row.status = "rejected".into();
    row.failure_notice = Some("pending".into());
    let file = json!({"version":1,"scopes":{(SCOPE):[row]}});
    storage
        .write(ACTIVITY_FILE, file.to_string().as_bytes())
        .unwrap();
    let mut log = ActivityLog::new(&storage);
    assert!(log.relay_pending(SCOPE, BEFORE - 1));
    assert_eq!(log.list(SCOPE)[0].status, "pending");
    assert!(log.take_failure_notices(SCOPE).is_empty());
    assert!(log.settle_relay(SCOPE, &felt_of(MESSAGE), &felt_of("0x7")));
    assert_eq!(log.list(SCOPE)[0].status, "pending");
}
