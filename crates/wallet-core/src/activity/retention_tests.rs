//! Unit tests for which rows the activity log keeps, over an in-memory `Storage`. The
//! extension's own cases are replayed in `bramble-core`'s `activity_upkeep_parity.rs`.

use super::super::log_file::encode;
use super::super::store::{ActivityLog, Log, MAX_ENTRIES_PER_SCOPE, MAX_FILE_BYTES};
use super::*;
use crate::host::testing::Memory;

fn scope(n: u64) -> String {
    format!("SN_SEPOLIA:{:#x}", 0x208_000 + n)
}

fn row(scope: &str, n: u64, status: &str, at: u64) -> Entry {
    Entry {
        account_id: scope.into(),
        amount: Some("1.5".into()),
        counterparty: Some("0x1".into()),
        direction: None,
        failure_notice: None,
        fee_payer: None,
        user_fee: None,
        relay: None,
        fee_paid: None,
        origin: Some("wallet".into()),
        submitted_price: None,
        finalized_on_l1: None,
        hash: format!("{:#x}", 0x1000 + n),
        kind: "transfer".into(),
        network_id: "SN_SEPOLIA".into(),
        not_found_count: None,
        seen_on_chain: None,
        charged_fee_read: None,
        status: status.into(),
        submitted_at: at,
        summary: "Send 1.5 STRK to 0x1".into(),
        token: Some("STRK".into()),
        token_address: None,
    }
}

fn hashes(log: &mut ActivityLog<'_>, scope: &str) -> Vec<String> {
    log.list(scope).into_iter().map(|e| e.hash).collect()
}

fn hash(n: u64) -> String {
    format!("{:#x}", 0x1000 + n)
}

#[test]
fn owed_rows_outlive_newer_settled_ones() {
    let s = scope(0);
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    // Row 0 is the oldest and settled; rows 1 and 2 are older than every later row but owed.
    log.record(row(&s, 0, "accepted", 1));
    log.record(row(&s, 1, "pending", 2));
    let mut noticed = row(&s, 2, "reverted", 3);
    noticed.failure_notice = Some("pending".into());
    log.record(noticed);
    let mut retired = row(&s, 3, "pending", 4);
    retired.failure_notice = Some("delivered".into());
    log.record(retired);
    for n in 4..MAX_ENTRIES_PER_SCOPE as u64 + 2 {
        log.record(row(&s, n, "accepted", n + 10));
    }
    let kept = hashes(&mut log, &s);
    assert_eq!(kept.len(), MAX_ENTRIES_PER_SCOPE);
    assert!(
        kept.contains(&hash(1)) && kept.contains(&hash(2)),
        "owed rows stay"
    );
    assert!(!kept.contains(&hash(0)), "oldest settled dropped");
    assert!(
        !kept.contains(&hash(3)),
        "a delivered notice is owed nothing"
    );
}

#[test]
fn age_decides_not_position() {
    let s = scope(0);
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    // Recorded newest first, so position and age disagree.
    let full = MAX_ENTRIES_PER_SCOPE as u64;
    for n in 0..full {
        log.record(row(&s, n, "accepted", 10_000 - n));
    }
    log.record(row(&s, 999, "pending", 20_000));
    let kept = hashes(&mut log, &s);
    assert!(kept.contains(&hash(0)), "the newest old row stays");
    assert!(
        !kept.contains(&hash(full - 1)),
        "the oldest goes, recorded last or not"
    );
}

#[test]
fn the_oldest_settled_scope_goes_past_the_limit() {
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    // Scope 0 is the oldest and owed; scope 1 the oldest settled.
    log.record(row(&scope(0), 0, "pending", 1));
    for n in 1..MAX_ACTIVITY_SCOPES as u64 {
        log.record(row(&scope(n), n, "accepted", n + 1));
    }
    log.record(row(&scope(99), 99, "pending", 1_000));
    assert_eq!(hashes(&mut log, &scope(0)).len(), 1, "owed scope kept");
    assert!(
        hashes(&mut log, &scope(1)).is_empty(),
        "oldest settled scope evicted"
    );
    assert_eq!(hashes(&mut log, &scope(2)).len(), 1);
    assert_eq!(
        hashes(&mut log, &scope(99)).len(),
        1,
        "the written scope stays"
    );
}

#[test]
fn a_scope_with_no_rows_is_not_counted() {
    let mut scopes = BTreeMap::new();
    for n in 0..MAX_ACTIVITY_SCOPES as u64 {
        scopes.insert(scope(n), vec![row(&scope(n), n, "accepted", n + 1)]);
    }
    scopes.insert(scope(98), Vec::new());
    scopes.insert(scope(99), vec![row(&scope(99), 99, "accepted", 0)]);
    within_scope_limit(&mut scopes, &scope(99));
    assert_eq!(scopes.len(), MAX_ACTIVITY_SCOPES);
    assert!(scopes.contains_key(&scope(99)) && !scopes.contains_key(&scope(0)));
}

// Every scope full of long settled rows: well past what a load reads. Scope `s`'s row `n` is
// `row(s * 1000 + n)`, older as `n` is smaller.
fn oversized() -> Log {
    let mut scopes = BTreeMap::new();
    for s in 0..MAX_ACTIVITY_SCOPES as u64 {
        let id = scope(s);
        let rows = (0..MAX_ENTRIES_PER_SCOPE as u64)
            .map(|n| {
                let mut e = row(&id, s * 1_000 + n, "accepted", 1_000 + n * 100 + s);
                e.summary = "x".repeat(200);
                e.counterparty = Some("y".repeat(200));
                e
            })
            .collect();
        scopes.insert(id, rows);
    }
    Log {
        scopes,
        sync: Vec::new(),
    }
}

#[test]
fn an_oversized_log_sheds_its_oldest_settled_rows_and_loads_again() {
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    let mut big = oversized();
    let first = scope(0);
    // Scope 0's two oldest rows: the one just recorded, and one still owed.
    if let Some(row) = big.scopes.get_mut(&first).and_then(|rows| rows.get_mut(1)) {
        row.status = "pending".into();
    }
    assert!(encode(&big.scopes, &big.sync).is_some_and(|b| b.len() as u64 > MAX_FILE_BYTES));
    let kept = hash(0);
    assert!(log.save_keeping(&big, Some((&first, &kept))));
    let listed = hashes(&mut log, &first);
    assert!(listed.contains(&kept), "the kept row is never shed");
    assert!(listed.contains(&hash(1)), "owed rows go last");
    assert!(
        !hashes(&mut log, &scope(1)).contains(&hash(1_000)),
        "the oldest settled go first"
    );
    let newest = hash(49 * 1_000 + MAX_ENTRIES_PER_SCOPE as u64 - 1);
    assert!(hashes(&mut log, &scope(49)).contains(&newest));
}

#[test]
fn an_all_owed_log_still_sheds_to_fit() {
    let mut big = oversized();
    for row in big.scopes.values_mut().flatten() {
        row.status = "pending".into();
    }
    let body = fitted(&big.scopes, &big.sync, None);
    assert!(body.is_some_and(|b| b.len() as u64 <= MAX_FILE_BYTES));
}

// Audit M1: a discovered row (no `origin`) goes before the wallet's own, however new it is.
#[test]
fn wallet_recorded_rows_outrank_newer_discovered_ones() {
    let s = scope(0);
    let full = MAX_ENTRIES_PER_SCOPE as u64;
    let mut rows: Vec<Entry> = (0..full).map(|n| row(&s, n, "accepted", n + 1)).collect();
    let mut discovered = row(&s, 999, "accepted", 10_000);
    discovered.origin = None;
    rows.push(discovered);
    keep_best(&mut rows, MAX_ENTRIES_PER_SCOPE);
    assert!(
        rows.iter().all(|e| e.origin.is_some()),
        "the discovered row goes"
    );

    // The byte budget sheds in the same order: one byte over sheds the discovered row only.
    let mut discovered = row(&s, 999, "accepted", 10_000);
    discovered.origin = None;
    let scopes = BTreeMap::from([(s.clone(), vec![row(&s, 0, "accepted", 1), discovered])]);
    let left = within_byte_budget(&scopes, 1, None);
    assert_eq!(
        left[&s].iter().map(|e| e.hash.clone()).collect::<Vec<_>>(),
        vec![hash(0)]
    );
}
