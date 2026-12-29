//! Unit tests for the activity store (kept apart to hold `store.rs` under 500 lines), over an
//! in-memory `Storage`.

use super::*;
use crate::host::testing::Memory;

const SCOPE: &str = "SN_SEPOLIA:0x208361e3911b1d93a704400b88e7e53a89171fce64dbb48f8479e4f44b398d9";

fn entry(hash: &str, at: u64) -> Entry {
    Entry {
        account_id: SCOPE.into(),
        amount: Some("1.5".into()),
        counterparty: Some("0x1".into()),
        direction: None,
        failure_notice: None,
        fee_payer: None,
        user_fee: None,
        relay: None,
        fee_paid: None,
        origin: None,
        submitted_price: None,
        finalized_on_l1: None,
        hash: hash.into(),
        kind: "transfer".into(),
        network_id: "SN_SEPOLIA".into(),
        not_found_count: None,
        seen_on_chain: None,
        charged_fee_read: None,
        status: "pending".into(),
        submitted_at: at,
        summary: "Send 1.5 STRK to 0x1…0x1".into(),
        token: Some("STRK".into()),
        token_address: None,
    }
}

fn found(status: TxStatus) -> Observation {
    Observation::Found {
        status,
        accepted_finality: false,
        finalized_on_l1: false,
        seen: true,
    }
}

#[test]
fn round_trip_dedup_and_cap() {
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    assert!(log.record(entry("0xab", 1)));
    assert!(log.record(entry("0x0ab", 2)), "same felt is kept once");
    assert_eq!(log.list(SCOPE).len(), 1);
    for n in 0..MAX_ENTRIES_PER_SCOPE as u64 + 5 {
        log.record(entry(&format!("{:#x}", n + 0x1000), n + 10));
    }
    let listed = log.list(SCOPE);
    assert_eq!(listed.len(), MAX_ENTRIES_PER_SCOPE);
    assert!(listed
        .windows(2)
        .all(|w| w[0].submitted_at >= w[1].submitted_at));
    assert!(listed.iter().all(|e| e.hash != "0xab"), "oldest dropped");
}

// `disappearedOutcome`: three misses reject only a transaction the wallet saw that is not accepted.
#[test]
fn status_moves_forward_and_only_a_seen_transaction_disappears() {
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    let misses = |log: &mut ActivityLog, hash: &Felt, n: usize| -> Vec<Option<TxStatus>> {
        (0..n)
            .map(|_| log.observe(SCOPE, hash, Observation::NotFound))
            .collect()
    };
    let pending = Some(TxStatus::Pending);

    // Seen (RECEIVED reads as a seen pending), then gone: rejected at the third miss.
    let seen = Felt::from(0xcdu8);
    log.record(entry("0xcd", 2));
    assert_eq!(misses(&mut log, &seen, 1), [pending]);
    assert_eq!(log.observe(SCOPE, &seen, found(TxStatus::Pending)), pending);
    assert_eq!(
        misses(&mut log, &seen, 3),
        [pending, pending, Some(TxStatus::Rejected)]
    );
    assert_eq!(
        log.observe(SCOPE, &seen, found(TxStatus::Accepted)),
        Some(TxStatus::Rejected)
    );
    let row = |log: &mut ActivityLog, hash: &str| {
        log.list(SCOPE)
            .into_iter()
            .find(|e| e.hash == hash)
            .map(|e| (e.status, e.not_found_count, e.seen_on_chain))
    };
    assert_eq!(
        row(&mut log, "0xcd"),
        Some(("rejected".into(), Some(3), Some(true)))
    );
    // The typed row (`isActivityEntry`) keeps `seenOnChain` rather than dropping the row.
    assert!(log
        .scope(SCOPE)
        .iter()
        .any(|e| e.hash == "0xcd" && e.seen_on_chain == Some(true)));

    // A row stored before the flag reads its status: pre-confirmed counts as seen.
    let legacy = Felt::from(0x12u8);
    log.record(Entry {
        status: "preconfirmed".into(),
        ..entry("0x12", 3)
    });
    assert_eq!(
        misses(&mut log, &legacy, 3),
        [
            Some(TxStatus::Preconfirmed),
            Some(TxStatus::Preconfirmed),
            Some(TxStatus::Rejected)
        ]
    );
    // `owesNotice`: a pre-confirmed row that turns rejected owes one notice; the seen pending
    // row above owes none, as the Send flow reported its own failure.
    let notice = |log: &mut ActivityLog, hash: &str| {
        log.list(SCOPE)
            .into_iter()
            .find(|e| e.hash == hash)
            .and_then(|e| e.failure_notice)
    };
    assert_eq!(notice(&mut log, "0x12").as_deref(), Some("pending"));
    assert_eq!(notice(&mut log, "0xcd"), None);

    // Never seen (a synthesized pending is found, not seen): stays pending and retires.
    let unseen = Felt::from(0xefu8);
    log.record(entry("0xef", 4));
    let synthesized = Observation::Found {
        status: TxStatus::Pending,
        accepted_finality: false,
        finalized_on_l1: false,
        seen: false,
    };
    assert_eq!(log.observe(SCOPE, &unseen, synthesized), pending);
    assert_eq!(misses(&mut log, &unseen, 4), [pending; 4]);
    assert_eq!(
        row(&mut log, "0xef"),
        Some(("pending".into(), Some(4), None))
    );
    assert!(log.retire_expired(SCOPE, u64::MAX / 2) >= 1);
    let retired = log.list(SCOPE).into_iter().find(|e| e.hash == "0xef");
    assert_eq!(
        retired.map(|e| (e.status, e.failure_notice)),
        Some(("pending".into(), Some("pending".into())))
    );

    // Accepted is never declared gone: a later not-found is a lagging node.
    let accepted = Felt::from(0xabu8);
    log.record(entry("0xab", 1));
    assert_eq!(
        log.observe(SCOPE, &accepted, found(TxStatus::Accepted)),
        Some(TxStatus::Accepted)
    );
    assert_eq!(
        log.observe(SCOPE, &accepted, found(TxStatus::Pending)),
        Some(TxStatus::Accepted)
    );
    assert_eq!(
        misses(&mut log, &accepted, 5),
        [Some(TxStatus::Accepted); 5]
    );
    assert_eq!(
        log.observe(SCOPE, &Felt::from(9u8), found(TxStatus::Accepted)),
        None
    );
}

#[test]
fn terminal_entries_ignore_late_observations() {
    let hash = Felt::from(0xabu8);
    for (status, finalized_on_l1) in [
        (TxStatus::Rejected, false),
        (TxStatus::Reverted, false),
        (TxStatus::Accepted, true),
    ] {
        let storage = Memory::default();
        let mut log = ActivityLog::new(&storage);
        let mut row = entry("0xab", 1);
        row.status = status_text(status).into();
        row.finalized_on_l1 = Some(finalized_on_l1);
        assert!(log.record(row.clone()));
        for _ in 0..NOT_FOUND_FAILURE_THRESHOLD {
            assert_eq!(
                log.observe(SCOPE, &hash, Observation::NotFound),
                Some(status)
            );
        }
        assert_eq!(
            log.observe(SCOPE, &hash, found(TxStatus::Pending)),
            Some(status)
        );
        assert_eq!(log.list(SCOPE), vec![row]);
    }
}

// Mobile's version of this test also checks that wallet deletion removes every activity file;
// deletion is the host's (`Storage` has no delete), so that half stays with mobile's `remove`.
#[test]
fn corrupt_file_is_quarantined_not_overwritten() {
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    let keys = |storage: &Memory| storage.0.borrow().keys().cloned().collect::<Vec<_>>();
    storage.write(ACTIVITY_FILE, b"{not json").unwrap();
    assert!(log.list(SCOPE).is_empty());
    assert_eq!(
        storage
            .read("activity.v1.corrupt-0.json")
            .unwrap()
            .as_deref(),
        Some(&b"{not json"[..])
    );
    storage
        .write(ACTIVITY_FILE, br#"{"version":2,"scopes":{}}"#)
        .unwrap();
    assert!(log.record(entry("0xab", 1)));
    assert!(storage
        .read("activity.v1.corrupt-1.json")
        .unwrap()
        .is_some());
    assert_eq!(log.list(SCOPE).len(), 1);
    assert_eq!(
        keys(&storage),
        [
            "activity.v1.corrupt-0.json",
            "activity.v1.corrupt-1.json",
            ACTIVITY_FILE
        ]
    );
    // Over the size bound, even when it parses.
    let mut big = br#"{"version":1,"scopes":{}}"#.to_vec();
    big.resize(MAX_FILE_BYTES as usize + 1, b' ');
    storage.write(ACTIVITY_FILE, &big).unwrap();
    assert!(log.list(SCOPE).is_empty());
    assert!(storage
        .read("activity.v1.corrupt-2.json")
        .unwrap()
        .is_some());
    assert!(storage.read(ACTIVITY_FILE).unwrap().is_none());
}

// Storage that cannot move files and, when `.1`, cannot read them either.
struct Stuck(Memory, bool);
impl Storage for Stuck {
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, crate::Error> {
        if self.1 {
            return Err(crate::Error::storage("read"));
        }
        self.0.read(key)
    }
    fn write(&self, key: &str, value: &[u8]) -> Result<(), crate::Error> {
        self.0.write(key, value)
    }
    fn rename(&self, _: &str, _: &str) -> Result<(), crate::Error> {
        Err(crate::Error::storage("rename"))
    }
}

#[test]
fn a_file_that_cannot_be_set_aside_is_never_overwritten() {
    for failing_reads in [false, true] {
        let storage = Stuck(Memory::default(), failing_reads);
        storage.0.write(ACTIVITY_FILE, b"{not json").unwrap();
        let mut log = ActivityLog::new(&storage);
        assert!(log.list(SCOPE).is_empty());
        assert!(log.unread());
        assert!(!log.record(entry("0xab", 1)));
        log.mark_unavailable(SCOPE, 5);
        assert_eq!(
            storage.0.read(ACTIVITY_FILE).unwrap().as_deref(),
            Some(&b"{not json"[..])
        );
    }
}

#[test]
fn invalid_entries_are_dropped() {
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    assert!(log.list(SCOPE).is_empty() && !log.unread());
    let mut bad = entry("0xab", 1);
    bad.summary = String::new();
    assert!(!log.record(bad));
    let mut wrong_scope = entry("0xab", 1);
    wrong_scope.network_id = "SN_MAIN".into();
    assert!(!log.record(wrong_scope));
    assert!(storage.read(ACTIVITY_FILE).unwrap().is_none());
}

#[test]
fn an_expired_unresolved_entry_is_retired_once_and_its_notice_delivered_once() {
    use super::observation::UNRESOLVED_WINDOW_MS as HOUR;
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    log.record(entry("0xab", 1_000));
    log.record(entry("0xcd", 1_000 + HOUR));
    let mut accepted = entry("0xef", 1_000);
    accepted.status = "accepted".into();
    log.record(accepted);

    assert_eq!(
        log.retire_expired(SCOPE, 1_000 + HOUR - 1),
        0,
        "inside the hour"
    );
    assert!(log.take_failure_notices(SCOPE).is_empty());
    assert_eq!(log.retire_expired(SCOPE, 1_000 + HOUR), 1);
    assert_eq!(log.retire_expired(SCOPE, 1_000 + HOUR), 0, "retired once");

    let retired = log.list(SCOPE);
    let retired = retired.iter().find(|e| e.hash == "0xab").unwrap();
    assert_eq!(retired.status, "pending", "the status is never invented");
    assert_eq!(retired.failure_notice.as_deref(), Some("pending"));

    let taken = log.take_failure_notices(SCOPE);
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].hash, "0xab");
    assert!(log.take_failure_notices(SCOPE).is_empty(), "delivered once");
    assert_eq!(
        log.retire_expired(SCOPE, u64::MAX),
        1,
        "only 0xcd is left to retire"
    );
    assert!(log.take_failure_notices("SN_SEPOLIA:0x1").is_empty());
}

#[test]
fn an_accepted_or_preconfirmed_entry_that_fails_owes_one_notice() {
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    for (hash, status) in [
        ("0xa1", "preconfirmed"),
        ("0xa2", "accepted"),
        ("0xa3", "pending"),
        ("0xa4", "accepted"),
    ] {
        let mut e = entry(hash, 1_000);
        e.status = status.into();
        e.seen_on_chain = Some(true);
        if hash == "0xa4" {
            e.failure_notice = Some("delivered".into());
        }
        log.record(e);
    }
    let hash = |h: &str| felt::parse(h).unwrap();
    // Preconfirmed, then gone: seen on chain, so rejected after three misses.
    for _ in 0..NOT_FOUND_FAILURE_THRESHOLD {
        log.observe(SCOPE, &hash("0xa1"), Observation::NotFound);
    }
    assert_eq!(
        log.observe(SCOPE, &hash("0xa2"), found(TxStatus::Reverted)),
        Some(TxStatus::Reverted)
    );
    // Pending to rejected is the Send flow's own failure: no notice.
    for _ in 0..NOT_FOUND_FAILURE_THRESHOLD {
        log.observe(SCOPE, &hash("0xa3"), Observation::NotFound);
    }
    // Already noticed (retired unresolved, then reverted): not owed again.
    log.observe(SCOPE, &hash("0xa4"), found(TxStatus::Reverted));

    let rows = log.list(SCOPE);
    let status = |h: &str| rows.iter().find(|e| e.hash == h).unwrap().status.clone();
    assert_eq!(status("0xa1"), "rejected");
    assert_eq!(status("0xa3"), "rejected");
    assert_eq!(status("0xa4"), "reverted");

    let mut taken: Vec<_> = log
        .take_failure_notices(SCOPE)
        .into_iter()
        .map(|e| e.hash)
        .collect();
    taken.sort();
    assert_eq!(taken, ["0xa1", "0xa2"]);
    assert!(log.take_failure_notices(SCOPE).is_empty(), "delivered once");
}

#[test]
fn notices_are_drained_at_most_five_at_a_time() {
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    for n in 1..=7u8 {
        log.record(entry(&format!("0x{n:x}"), 1));
    }
    assert_eq!(log.retire_expired(SCOPE, u64::MAX), 7);
    assert_eq!(log.take_failure_notices(SCOPE).len(), 5);
    assert_eq!(log.take_failure_notices(SCOPE).len(), 2);
    assert!(log.take_failure_notices(SCOPE).is_empty());
}

#[test]
fn an_observation_reaches_every_leg_of_a_transaction() {
    use crate::history::activity::{ActivityEntry, ActivityKind};
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    let leg = |token: &str| ActivityEntry {
        account_id: SCOPE.into(),
        amount: Some("1".into()),
        counterparty: Some("0x5".into()),
        direction: None,
        failure_notice: None,
        fee_payer: None,
        user_fee: None,
        relay: None,
        fee_paid: None,
        origin: None,
        submitted_price: None,
        finalized_on_l1: None,
        hash: "0xab".into(),
        kind: ActivityKind::Transfer,
        network: crate::NetworkId::Sepolia,
        not_found_count: None,
        seen_on_chain: None,
        charged_fee_read: None,
        status: TxStatus::Accepted,
        submitted_at: 1,
        summary: format!("Received 1 {token} from 0x5"),
        token: Some(token.into()),
        token_address: None,
    };
    // A swap's two legs share one hash and are stored as two rows.
    log.merge(SCOPE, &[leg("STRK"), leg("ETH")], 1);
    assert_eq!(log.list(SCOPE).len(), 2);
    let settled = Observation::Found {
        status: TxStatus::Accepted,
        accepted_finality: true,
        finalized_on_l1: true,
        seen: true,
    };
    assert_eq!(
        log.observe(SCOPE, &Felt::from(0xabu8), settled),
        Some(TxStatus::Accepted)
    );
    assert!(log
        .list(SCOPE)
        .iter()
        .all(|e| e.finalized_on_l1 == Some(true)));
}

// A22: the extension's `chargedFeeRead` is `true` or absent. Both validators take `true` and
// refuse anything else, and an observation rewrites the row without losing it.
#[test]
fn charged_fee_read_is_true_or_absent_and_survives_a_rewrite() {
    use crate::history::activity::entry_from_json;
    let flagged = |value: serde_json::Value, hash: &str| {
        let mut row = serde_json::to_value(entry(hash, 1)).unwrap();
        row["chargedFeeRead"] = value;
        row
    };
    let rows = [
        flagged(true.into(), "0xa1"),
        flagged(false.into(), "0xa2"),
        flagged("true".into(), "0xa3"),
    ];
    for (row, ok) in rows.iter().zip([true, false, false]) {
        let typed = crate::js::json::parse(&row.to_string()).unwrap();
        assert_eq!(entry_from_json(&typed).is_some(), ok, "{row}");
    }
    let file = serde_json::json!({"version": 1, "scopes": {SCOPE: rows}});
    let storage = Memory::default();
    storage
        .write(ACTIVITY_FILE, file.to_string().as_bytes())
        .unwrap();
    let mut log = ActivityLog::new(&storage);
    let hashes = |log: &mut ActivityLog| {
        log.list(SCOPE)
            .into_iter()
            .map(|e| e.hash)
            .collect::<Vec<_>>()
    };
    assert_eq!(hashes(&mut log), ["0xa1"]);
    assert_eq!(
        log.observe(SCOPE, &Felt::from(0xa1u8), found(TxStatus::Accepted)),
        Some(TxStatus::Accepted)
    );
    let stored = String::from_utf8(storage.read(ACTIVITY_FILE).unwrap().unwrap()).unwrap();
    assert!(stored.contains(r#""chargedFeeRead":true"#), "{stored}");
    let row = log.list(SCOPE).remove(0);
    assert_eq!(
        (row.status.as_str(), row.charged_fee_read),
        ("accepted", Some(true))
    );
    assert_eq!(log.scope(SCOPE)[0].charged_fee_read, Some(true));
}

#[path = "observe_tests.rs"]
mod observe_tests;
