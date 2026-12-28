//! Which rows the activity log keeps (`activity-retention.ts`). Every rule selects by a field,
//! never by position, since the stored order says nothing about age (Sherlock 203): a scope keeps
//! its owed rows first, then the rows this wallet recorded (`origin` `"wallet"`), then its newest
//! by `submitted_at`; the log keeps at most
//! `MAX_ACTIVITY_SCOPES` scopes (Sherlock 158), a scope still owed something evicted only after
//! every settled one. The byte budget is the file's own: a write that would outgrow what a load
//! reads sheds its oldest settled rows first, owed ones only after them, never the row just
//! recorded, so a saved log always loads again (the extension's `withinByteBudget`, measured in
//! this file's bytes).
//!
//! Departure (audit M1): the extension's `keepOrder` ranks by owed, then age only, so a feed's
//! third-party rows dated ahead of the wallet's own could shed every row it recorded. Here a
//! wallet-recorded row outranks every discovered one, in `keep_best` and the byte budget alike.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};

use super::log_file::encode;
use super::store::{Entry, SyncRecord, MAX_FILE_BYTES};

/// Account scopes kept in the log (`MAX_ACTIVITY_SCOPES`).
pub const MAX_ACTIVITY_SCOPES: usize = 50;

/// `isOwed`: a failure notice not yet shown, or a transaction still under observation. A retired
/// row whose notice was delivered keeps its unresolved status but is owed nothing (#677).
pub fn is_owed(entry: &Entry) -> bool {
    match entry.failure_notice.as_deref() {
        Some(notice) => notice == "pending",
        None => matches!(entry.status.as_str(), "pending" | "preconfirmed"),
    }
}

fn is_wallet_recorded(entry: &Entry) -> bool {
    entry.origin.as_deref() == Some("wallet")
}

// `keepOrder`, plus the wallet's own rows: owed rows first, then wallet-recorded, then the newest.
fn keep_order(left: &Entry, right: &Entry) -> Ordering {
    is_owed(right)
        .cmp(&is_owed(left))
        .then_with(|| is_wallet_recorded(right).cmp(&is_wallet_recorded(left)))
        .then_with(|| right.submitted_at.cmp(&left.submitted_at))
}

/// The scope's best `limit` rows by `keepOrder`, stored oldest first, as `record` appends.
pub(super) fn keep_best(rows: &mut Vec<Entry>, limit: usize) {
    rows.sort_by(keep_order);
    rows.truncate(limit);
    rows.sort_by_key(|entry| entry.submitted_at);
}

/// `withinScopeLimit`: drops whole scopes past `MAX_ACTIVITY_SCOPES`. `written` always stays;
/// the rest rank owed before settled, then by their newest row. A scope with no rows is not one.
pub(super) fn within_scope_limit(scopes: &mut BTreeMap<String, Vec<Entry>>, written: &str) {
    scopes.retain(|scope, rows| !rows.is_empty() || scope == written);
    if scopes.len() <= MAX_ACTIVITY_SCOPES {
        return;
    }
    let mut ranked: Vec<(bool, u64, &String)> = scopes
        .iter()
        .filter(|(scope, _)| *scope != written)
        .map(|(scope, rows)| {
            let newest = rows.iter().map(|e| e.submitted_at).max().unwrap_or(0);
            (rows.iter().any(is_owed), newest, scope)
        })
        .collect();
    ranked.sort_by(|left, right| right.0.cmp(&left.0).then(right.1.cmp(&left.1)));
    let kept: HashSet<String> = ranked
        .into_iter()
        .take(MAX_ACTIVITY_SCOPES - 1)
        .map(|(_, _, scope)| scope.clone())
        .collect();
    scopes.retain(|scope, _| scope == written || kept.contains(scope));
}

/// The file's bytes, trimmed to what a load reads (`MAX_FILE_BYTES`) by `within_byte_budget`;
/// `None` when even trimmed it does not fit, so it is not written.
pub(super) fn fitted(
    scopes: &BTreeMap<String, Vec<Entry>>,
    sync: &[SyncRecord],
    kept: Option<(&str, &str)>,
) -> Option<Vec<u8>> {
    let limit = usize::try_from(MAX_FILE_BYTES).ok()?;
    let body = encode(scopes, sync)?;
    if body.len() <= limit {
        return Some(body);
    }
    let trimmed = within_byte_budget(scopes, body.len() - limit, kept);
    encode(&trimmed, sync).filter(|body| body.len() <= limit)
}

/// The scopes with at least `excess` bytes of rows shed: the oldest settled first (discovered
/// before wallet-recorded), owed rows only after every settled one, and never `kept`
/// (`(scope, hash)` of the row just recorded). A row's own JSON is at most what removing it
/// saves, so the result is never short.
fn within_byte_budget(
    scopes: &BTreeMap<String, Vec<Entry>>,
    excess: usize,
    kept: Option<(&str, &str)>,
) -> BTreeMap<String, Vec<Entry>> {
    let mut candidates: Vec<(&str, usize, &Entry)> = scopes
        .iter()
        .flat_map(|(scope, rows)| {
            rows.iter()
                .enumerate()
                .map(move |(i, e)| (scope.as_str(), i, e))
        })
        .filter(|(scope, _, entry)| kept != Some((scope, entry.hash.as_str())))
        .collect();
    // Shed in reverse `keep_order`: the row a scope would keep last goes first.
    candidates.sort_by(|(_, _, left), (_, _, right)| keep_order(right, left));
    let mut shed = 0;
    let mut evicted: HashSet<(&str, usize)> = HashSet::new();
    for (scope, index, entry) in candidates {
        if shed >= excess {
            break;
        }
        shed += serde_json::to_vec(entry).map_or(0, |bytes| bytes.len());
        evicted.insert((scope, index));
    }
    scopes
        .iter()
        .map(|(scope, rows)| {
            let rows = rows
                .iter()
                .enumerate()
                .filter(|(i, _)| !evicted.contains(&(scope.as_str(), *i)))
                .map(|(_, e)| e.clone())
                .collect();
            (scope.clone(), rows)
        })
        .collect()
}

#[cfg(test)]
#[path = "retention_tests.rs"]
mod tests;
