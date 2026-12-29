//! The store's cases, mined from the extension's `maturity-store.test.ts` and
//! `maturity-durable-store.test.ts`, plus the fail-closed reads this port adds.

use std::sync::Arc;

use serde_json::{json, Value};

use super::*;
use crate::host::testing::Memory;
use crate::send::maturity::LiveSends;
use crate::send::maturity::{PRIOR_WRITE_STRANDED, PRIOR_WRITE_UNRESOLVED, SERVICE_UNAVAILABLE};

fn f(value: u64) -> Felt {
    Felt::from(value)
}

pub(crate) fn scope() -> MaturityScope {
    MaturityScope::of(NetworkId::Sepolia, &f(0xabc), f(0x123)).unwrap()
}

fn other(account: u64) -> MaturityScope {
    MaturityScope::of(NetworkId::Mainnet, &f(account), f(0x123)).unwrap()
}

pub(crate) fn signed(hash: u64) -> MaturityRecord {
    MaturityRecord::Submitting(Claim::Signed(SignedSubmission {
        transaction_hash: f(hash),
        sender: f(0xdef),
        nonce: f(5),
    }))
}

pub(crate) fn unsigned(route: Option<Route>, slots: Option<Vec<u64>>) -> MaturityRecord {
    MaturityRecord::Submitting(Claim::Unsigned {
        route,
        write_once_slots: slots.map(|slots| slots.into_iter().map(f).collect()),
    })
}

pub(crate) fn submitted(hash: u64, block: Option<u64>) -> MaturityRecord {
    MaturityRecord::Submitted {
        transaction_hash: f(hash),
        accepted_block: block,
    }
}

fn stored(memory: &Memory) -> Value {
    serde_json::from_slice(&memory.0.borrow()[MATURITY_FILE]).unwrap()
}

fn put(memory: &Memory, rows: Value) {
    let bytes = serde_json::to_vec(&rows).unwrap();
    memory.0.borrow_mut().insert(MATURITY_FILE.into(), bytes);
}

fn row(fields: Value) -> Value {
    let mut row = json!({
        "accountId": "SN_SEPOLIA:0xabc", "networkId": "SN_SEPOLIA", "poolAddress": "0x123"
    });
    let fields = fields.as_object().unwrap().clone();
    row.as_object_mut().unwrap().extend(fields);
    row
}

fn mainnet_floor(account: &str) -> Value {
    json!({
        "accountId": format!("SN_MAIN:{account}"), "networkId": "SN_MAIN", "poolAddress": "0x123",
        "state": "released", "acceptedBlock": 3
    })
}

#[test]
fn every_record_round_trips_in_the_extensions_row_shape() {
    let memory = Memory::default();
    let store = MaturityStore::new(&memory);
    let cases = [
        (
            signed(0x456),
            json!({"state": "submitting", "transactionHash": "0x456", "senderAddress": "0xdef", "nonce": "0x5"}),
        ),
        (unsigned(None, None), json!({"state": "submitting"})),
        (
            unsigned(Some(Route::Account), None),
            json!({"state": "submitting", "route": "account"}),
        ),
        (
            unsigned(Some(Route::Relay), Some(vec![0x51, 0x52])),
            json!({"state": "submitting", "route": "relay", "writeOnceSlots": ["0x51", "0x52"]}),
        ),
        (
            submitted(0x456, None),
            json!({"state": "submitted", "transactionHash": "0x456"}),
        ),
        (
            submitted(0x456, Some(50)),
            json!({"state": "submitted", "transactionHash": "0x456", "acceptedBlock": 50}),
        ),
        (
            MaturityRecord::Released { accepted_block: 60 },
            json!({"state": "released", "acceptedBlock": 60}),
        ),
    ];
    for (record, fields) in cases {
        store.write(&scope(), Some(&record)).unwrap();
        assert_eq!(stored(&memory), json!([row(fields)]));
        assert_eq!(store.read(&scope()).unwrap(), Some(record));
    }
}

#[test]
fn scopes_are_isolated_and_cleared_one_at_a_time() {
    let memory = Memory::default();
    let store = MaturityStore::new(&memory);
    assert_eq!(store.read(&scope()).unwrap(), None);
    store.write(&scope(), Some(&signed(1))).unwrap();
    store
        .write(&other(0xabc), Some(&submitted(2, None)))
        .unwrap();
    store.write(&scope(), None).unwrap();
    assert_eq!(store.read(&scope()).unwrap(), None);
    assert_eq!(store.read(&other(0xabc)).unwrap(), Some(submitted(2, None)));
}

#[test]
fn a_malformed_row_closes_its_scope_and_no_other() {
    let too_many: Vec<String> = (1..=65).map(|n| format!("0x{n:x}")).collect();
    let malformed = [
        json!({"state": "submitting", "transactionHash": "0x456"}),
        json!({"state": "submitting", "transactionHash": "0x0", "senderAddress": "0xdef", "nonce": "0x5"}),
        json!({"state": "submitting", "transactionHash": "0x456", "senderAddress": "0xdef", "nonce": 5}),
        json!({"state": "submitting", "transactionHash": "0x456", "senderAddress": "0xdef", "nonce": "0x5", "route": "account"}),
        json!({"state": "submitting", "route": "bridge"}),
        json!({"state": "submitting", "route": null}),
        json!({"state": "submitting", "acceptedBlock": 5}),
        json!({"state": "submitting", "route": "account", "writeOnceSlots": ["0x51"]}),
        json!({"state": "submitting", "writeOnceSlots": ["0x51"]}),
        json!({"state": "submitting", "route": "relay", "writeOnceSlots": []}),
        json!({"state": "submitting", "route": "relay", "writeOnceSlots": ["0x52", "0x51"]}),
        json!({"state": "submitting", "route": "relay", "writeOnceSlots": ["0x51", "0x51"]}),
        json!({"state": "submitting", "route": "relay", "writeOnceSlots": ["0x051"]}),
        json!({"state": "submitting", "route": "relay", "writeOnceSlots": ["0x0"]}),
        json!({"state": "submitting", "route": "relay", "writeOnceSlots": ["0x9", "0x10"]}),
        json!({"state": "submitting", "route": "relay", "writeOnceSlots": too_many}),
        json!({"state": "submitted"}),
        json!({"state": "submitted", "transactionHash": "0x456", "nonce": "0x5"}),
        json!({"state": "submitted", "transactionHash": "0x456", "acceptedBlock": -1}),
        json!({"state": "submitted", "transactionHash": "0x456", "acceptedBlock": 9_007_199_254_740_992_u64}),
        json!({"state": "released"}),
        json!({"state": "released", "acceptedBlock": 5, "transactionHash": "0x456"}),
        json!({"state": "settled", "transactionHash": "0x456"}),
        json!({"state": "submitted", "transactionHash": "0x456", "extra": true}),
    ];
    for fields in malformed {
        let memory = Memory::default();
        put(
            &memory,
            json!([row(fields.clone()), mainnet_floor("0xabc")]),
        );
        let store = MaturityStore::new(&memory);
        assert_eq!(
            store.read(&scope()),
            Err(StoreError::Unreadable),
            "{fields}"
        );
        assert_eq!(
            store.write(&scope(), None),
            Err(StoreError::Unreadable),
            "{fields}"
        );
        let floor = MaturityRecord::Released { accepted_block: 3 };
        assert_eq!(store.read(&other(0xabc)).unwrap(), Some(floor), "{fields}");
        // Another scope's write keeps the malformed row as written.
        store.write(&other(0xabc), None).unwrap();
        assert_eq!(stored(&memory), json!([row(fields.clone())]), "{fields}");
    }
}

#[test]
fn slots_sort_as_strings_as_the_extension_writes_them() {
    let memory = Memory::default();
    put(
        &memory,
        json!([row(
            json!({"state": "submitting", "route": "relay", "writeOnceSlots": ["0x10", "0x9"]})
        )]),
    );
    let store = MaturityStore::new(&memory);
    let read = store.read(&scope()).unwrap();
    assert_eq!(
        read,
        Some(unsigned(Some(Route::Relay), Some(vec![0x10, 0x9])))
    );
    // A record that would not read back is refused, and nothing is written.
    let unsorted = unsigned(Some(Route::Relay), Some(vec![0x9, 0x10]));
    assert_eq!(
        store.write(&scope(), Some(&unsorted)),
        Err(StoreError::Invalid)
    );
    let floor = MaturityRecord::Released {
        accepted_block: MAX_SAFE_INTEGER + 1,
    };
    assert_eq!(
        store.write(&scope(), Some(&floor)),
        Err(StoreError::Invalid)
    );
    assert_eq!(store.read(&scope()).unwrap(), read);
}

#[test]
fn an_unreadable_file_or_a_row_of_no_known_scope_closes_every_scope() {
    let rows = |rows: Value| serde_json::to_vec(&rows).unwrap();
    for contents in [
        b"not json".to_vec(),
        b"{}".to_vec(),
        rows(json!([7])),
        rows(json!([{"state": "released", "acceptedBlock": 1}])),
        // An account id of another network names no scope.
        rows(json!([{
            "accountId": "SN_MAIN:0xabc", "networkId": "SN_SEPOLIA", "poolAddress": "0x123",
            "state": "released", "acceptedBlock": 1
        }])),
    ] {
        let memory = Memory::default();
        memory.0.borrow_mut().insert(MATURITY_FILE.into(), contents);
        let store = MaturityStore::new(&memory);
        assert_eq!(store.read(&scope()), Err(StoreError::Unreadable));
        assert_eq!(store.read(&other(0x1)), Err(StoreError::Unreadable));
    }
}

#[test]
fn an_interim_builds_proof_base_block_is_read_and_dropped() {
    let memory = Memory::default();
    put(
        &memory,
        json!([row(
            json!({"state": "submitted", "transactionHash": "0x456", "proofBaseBlock": "anything"})
        )]),
    );
    let store = MaturityStore::new(&memory);
    assert_eq!(store.read(&scope()).unwrap(), Some(submitted(0x456, None)));
    store.write(&other(1), Some(&submitted(9, None))).unwrap();
    assert_eq!(
        stored(&memory)[0],
        row(json!({"state": "submitted", "transactionHash": "0x456"}))
    );
}

#[test]
fn a_record_is_replaced_only_while_it_names_the_hash() {
    let memory = Memory::default();
    let store = MaturityStore::new(&memory);
    let next = submitted(0x456, Some(50));
    let hash = f(0x456);
    assert!(!store
        .replace_if_current_hash(&scope(), &hash, Some(&next))
        .unwrap());
    assert_eq!(store.read(&scope()).unwrap(), None);
    for named in [signed(0x456), submitted(0x456, None)] {
        store.write(&scope(), Some(&named)).unwrap();
        assert!(store
            .replace_if_current_hash(&scope(), &hash, Some(&next))
            .unwrap());
        assert_eq!(store.read(&scope()).unwrap(), Some(next.clone()));
    }
    // A newer send's marker, or a bare claim, is not the resolved write.
    for newer in [signed(0x789), unsigned(Some(Route::Account), None)] {
        store.write(&scope(), Some(&newer)).unwrap();
        assert!(!store
            .replace_if_current_hash(&scope(), &hash, None)
            .unwrap());
        assert_eq!(store.read(&scope()).unwrap(), Some(newer));
    }
}

#[test]
fn the_conditional_releases_touch_only_their_own_marker() {
    let memory = Memory::default();
    let store = MaturityStore::new(&memory);
    let relay = unsigned(Some(Route::Relay), Some(vec![0x51, 0x52]));
    let slots = [f(0x51), f(0x52)];
    let floor = MaturityRecord::Released { accepted_block: 60 };
    for (record, unsigned_ok, relay_ok) in [
        (unsigned(Some(Route::Account), None), true, false),
        (unsigned(Some(Route::Relay), None), false, false),
        (unsigned(None, None), false, false),
        (relay.clone(), false, true),
        (signed(1), false, false),
        (submitted(1, None), false, false),
    ] {
        store.write(&scope(), Some(&record)).unwrap();
        assert_eq!(store.release_unsigned(&scope()).unwrap(), unsigned_ok);
        store.write(&scope(), Some(&record)).unwrap();
        let released = store.release_relay_claim(&scope(), &slots, 60).unwrap();
        assert_eq!(released, relay_ok, "{record:?}");
        let expected = if relay_ok { floor.clone() } else { record };
        assert_eq!(store.read(&scope()).unwrap(), Some(expected));
    }
    store.write(&scope(), Some(&relay)).unwrap();
    assert!(!store.release_relay_claim(&scope(), &[f(0x51)], 60).unwrap());
    assert_eq!(store.read(&scope()).unwrap(), Some(relay.clone()));
    // `releaseSubmitting` clears only the very marker it was handed, and never a floor.
    let narrower = unsigned(Some(Route::Relay), Some(vec![0x51]));
    assert!(!store.release_submitting(&scope(), &narrower).unwrap());
    assert!(store.release_submitting(&scope(), &relay).unwrap());
    store.write(&scope(), Some(&floor)).unwrap();
    assert!(!store.release_submitting(&scope(), &floor).unwrap());
    assert_eq!(store.read(&scope()).unwrap(), Some(floor));
}

#[test]
fn writes_past_the_legacy_cap_preserve_prior_blocks_and_guards() {
    let memory = Memory::default();
    let store = MaturityStore::new(&memory);
    // A pending receipt, a floor and a marker first, then settled rows up to the old cap.
    store.write(&other(1), Some(&submitted(1, None))).unwrap();
    let floor = MaturityRecord::Released { accepted_block: 1 };
    store.write(&other(2), Some(&floor)).unwrap();
    store.write(&other(3), Some(&signed(3))).unwrap();
    let cap = MAX_RECORDS as u64;
    for account in 4..=cap {
        let settled = submitted(account, Some(account));
        store.write(&other(account), Some(&settled)).unwrap();
    }
    assert_eq!(stored(&memory).as_array().unwrap().len(), MAX_RECORDS);
    store.write(&scope(), Some(&submitted(7, Some(7)))).unwrap();
    assert_eq!(stored(&memory).as_array().unwrap().len(), MAX_RECORDS + 1);
    assert_eq!(store.read(&other(4)).unwrap(), Some(submitted(4, Some(4))));
    for guard in 1..=3 {
        assert!(store.read(&other(guard)).unwrap().is_some());
    }
    assert_eq!(store.read(&scope()).unwrap(), Some(submitted(7, Some(7))));

    // A new settled row also survives a full journal of guards.
    let memory = Memory::default();
    let store = MaturityStore::new(&memory);
    for account in 1..=cap {
        store
            .write(&other(account), Some(&signed(account)))
            .unwrap();
    }
    store.write(&scope(), Some(&submitted(7, Some(7)))).unwrap();
    assert_eq!(stored(&memory).as_array().unwrap().len(), MAX_RECORDS + 1);
}

#[test]
fn unlock_anyway_clears_only_an_unclaimed_submitting_marker() {
    let memory = Memory::default();
    let live = Arc::new(LiveSends::default());
    let store = MaturityStore::new(&memory);
    assert_eq!(release_pending_write(&memory, &live, &scope()), Ok(false));
    let floor = MaturityRecord::Released { accepted_block: 1 };
    store.write(&scope(), Some(&floor)).unwrap();
    assert_eq!(release_pending_write(&memory, &live, &scope()), Ok(false));
    assert_eq!(store.read(&scope()).unwrap(), Some(floor));
    store
        .write(&scope(), Some(&unsigned(Some(Route::Relay), None)))
        .unwrap();
    // A send still running refuses it, so the marker its lost answer leaves stays.
    let claim = live.claim(&scope()).unwrap();
    assert_eq!(
        release_pending_write(&memory, &live, &scope()),
        Err(MaturityRefusal::Unresolved)
    );
    drop(claim);
    assert_eq!(release_pending_write(&memory, &live, &scope()), Ok(true));
    assert_eq!(store.read(&scope()).unwrap(), None);
    assert!(!live.is_live(&scope()));
}

#[test]
fn unlock_anyway_reopens_an_unreadable_scope() {
    let live = Arc::new(LiveSends::default());
    // A malformed row of this scope is dropped; the other scope's row stays.
    let memory = Memory::default();
    put(
        &memory,
        json!([row(json!({"state": "bogus"})), mainnet_floor("0x1")]),
    );
    assert_eq!(release_pending_write(&memory, &live, &scope()), Ok(true));
    let store = MaturityStore::new(&memory);
    assert_eq!(store.read(&scope()).unwrap(), None);
    assert!(store.read(&other(1)).unwrap().is_some());
    // An unreadable file is set aside whole.
    let memory = Memory::default();
    memory
        .0
        .borrow_mut()
        .insert(MATURITY_FILE.into(), b"[7]".to_vec());
    assert_eq!(release_pending_write(&memory, &live, &scope()), Ok(true));
    assert_eq!(memory.0.borrow()[UNREADABLE_FILE], b"[7]");
    assert_eq!(MaturityStore::new(&memory).read(&scope()).unwrap(), None);
}

#[test]
fn a_scope_is_claimed_by_one_send_at_a_time() {
    let live = Arc::new(LiveSends::default());
    let first = live.claim(&scope()).unwrap();
    assert!(live.claim(&scope()).is_none());
    assert!(live.claim(&other(1)).is_some());
    assert!(live.is_live(&scope()));
    drop(first);
    assert!(!live.is_live(&scope()));
    assert_eq!(scope().key(), "SN_SEPOLIA:0xabc|SN_SEPOLIA|0x123");
}

#[test]
fn the_refusals_read_as_the_extensions_messages() {
    assert_eq!(
        MaturityRefusal::Unresolved.to_string(),
        PRIOR_WRITE_UNRESOLVED
    );
    assert_eq!(MaturityRefusal::Stranded.to_string(), PRIOR_WRITE_STRANDED);
    assert_eq!(
        MaturityRefusal::ServiceUnavailable.to_string(),
        SERVICE_UNAVAILABLE
    );
    assert_eq!(
        MaturityRefusal::wait_exceeded(300_000).to_string(),
        "strk20 services unavailable: waiting for pool maturity did not finish within 300 s"
    );
    assert_eq!(
        MaturityRefusal::wait_exceeded(1_499),
        MaturityRefusal::WaitExceeded(1)
    );
    assert_eq!(
        MaturityRefusal::wait_exceeded(1_500),
        MaturityRefusal::WaitExceeded(2)
    );
}

#[test]
fn duplicate_scope_refuses_reads_and_writes_until_explicit_unlock() {
    let memory = Memory::default();
    let store = MaturityStore::new(&memory);
    let live = Arc::new(LiveSends::default());
    let _other = live.claim(&other(1)).unwrap();
    let floor = row(json!({"state":"released","acceptedBlock":1}));
    for second in [
        row(json!({"state":"released","acceptedBlock":3})),
        row(json!({"state":"submitting"})),
    ] {
        let rows = json!([floor, mainnet_floor("0x1"), second]);
        put(&memory, rows.clone());
        assert_eq!(store.read(&scope()), Err(StoreError::Unreadable));
        assert_eq!(store.write(&scope(), None), Err(StoreError::Unreadable));
        assert_eq!(stored(&memory), rows);
        assert_eq!(release_pending_write(&memory, &live, &scope()), Ok(true));
        assert_eq!(stored(&memory), json!([mainnet_floor("0x1")]));
    }
}

#[test]
fn whole_file_unlock_waits_for_other_live_claims() {
    let memory = Memory::default();
    let live = Arc::new(LiveSends::default());
    let store = MaturityStore::new(&memory);
    store.write(&scope(), Some(&signed(123))).unwrap();
    let mut rows = stored(&memory);
    rows.as_array_mut().unwrap().push(json!({}));
    for bytes in [serde_json::to_vec(&rows).unwrap(), b"broken".to_vec()] {
        memory
            .0
            .borrow_mut()
            .insert(MATURITY_FILE.into(), bytes.clone());
        let claim = live.claim(&scope()).unwrap();
        let before = memory.0.borrow().clone();
        assert_eq!(
            release_pending_write(&memory, &live, &other(2)),
            Err(MaturityRefusal::Unresolved)
        );
        assert_eq!(*memory.0.borrow(), before);
        drop(claim);
        assert_eq!(release_pending_write(&memory, &live, &other(2)), Ok(true));
        assert_eq!(memory.0.borrow()[UNREADABLE_FILE], bytes);
    }
}
