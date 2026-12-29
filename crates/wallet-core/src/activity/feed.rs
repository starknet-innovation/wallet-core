//! The history side of the one activity log (`store.rs`): typed `ActivityEntry` rows in and out,
//! `mergeActivity` of on-chain rows into a scope that already holds this wallet's submitted
//! transactions, and the `markHistorySynced` bookkeeping. Each is one read-modify-write of the
//! log, so under the caller's lock a merge can never overwrite a status the transactions side
//! just observed.

use super::retention;
use super::store::{newest_first, ActivityLog, Entry, SyncRecord, MAX_ENTRIES_PER_SCOPE};
use crate::history::activity::{
    is_activity_entry, merge_activity, ActivityEntry, ActivityOrigin, FailureNotice, FeePayer,
};
use crate::history::activity_rules::{
    direction_text, fee_json, kind_text, parse_direction, parse_kind, parse_status, price_json,
    relay_execution, relay_json, status_text, submitted_price, transaction_fee, user_fee,
    user_fee_json, without_planted_rows,
};
use crate::portfolio::model::{network_code, network_from_code};

/// Scopes whose history-read bookkeeping is kept (`activity.ts`'s sync cap).
const MAX_SYNC_SCOPES: usize = 50;
/// A stored row as the typed record; `None` unless it passes `isActivityEntry`.
pub fn typed(entry: &Entry) -> Option<ActivityEntry> {
    // An absent field stays absent; a present one its rule refuses refuses the row.
    fn read<T, R>(field: Option<T>, rule: impl Fn(T) -> Option<R>) -> Option<Option<R>> {
        field.map_or(Some(None), |value| rule(value).map(Some))
    }
    let row = ActivityEntry {
        account_id: entry.account_id.clone(),
        amount: entry.amount.clone(),
        charged_fee_read: entry.charged_fee_read,
        counterparty: entry.counterparty.clone(),
        direction: read(entry.direction.as_deref(), parse_direction)?,
        failure_notice: read(entry.failure_notice.as_deref(), |notice| match notice {
            "pending" => Some(FailureNotice::Pending),
            "delivered" => Some(FailureNotice::Delivered),
            _ => None,
        })?,
        fee_paid: read(entry.fee_paid.as_ref(), transaction_fee)?,
        fee_payer: read(entry.fee_payer.as_deref(), |payer| {
            (payer == "sponsor").then_some(FeePayer::Sponsor)
        })?,
        finalized_on_l1: entry.finalized_on_l1,
        hash: entry.hash.clone(),
        kind: parse_kind(&entry.kind)?,
        network: network_from_code(&entry.network_id)?,
        not_found_count: entry.not_found_count.map(u64::from),
        origin: read(entry.origin.as_deref(), |origin| {
            (origin == "wallet").then_some(ActivityOrigin::Wallet)
        })?,
        relay: read(entry.relay.as_ref(), relay_execution)?,
        seen_on_chain: entry.seen_on_chain,
        status: parse_status(&entry.status)?,
        submitted_at: entry.submitted_at,
        submitted_price: read(entry.submitted_price.as_ref(), submitted_price)?,
        summary: entry.summary.clone(),
        token: entry.token.clone(),
        token_address: entry.token_address.clone(),
        user_fee: read(entry.user_fee.as_ref(), user_fee)?,
    };
    is_activity_entry(&row).then_some(row)
}

/// A typed row in the stored shape; `None` when the shape cannot hold it. The store's own rules
/// (`store::valid`) are the reader's.
pub fn stored(entry: &ActivityEntry) -> Option<Entry> {
    Some(Entry {
        account_id: entry.account_id.clone(),
        amount: entry.amount.clone(),
        charged_fee_read: entry.charged_fee_read,
        counterparty: entry.counterparty.clone(),
        direction: entry.direction.map(|v| direction_text(v).into()),
        failure_notice: entry.failure_notice.map(|notice| {
            match notice {
                FailureNotice::Pending => "pending",
                FailureNotice::Delivered => "delivered",
            }
            .into()
        }),
        fee_paid: entry.fee_paid.as_ref().map(fee_json),
        fee_payer: entry.fee_payer.map(|FeePayer::Sponsor| "sponsor".into()),
        finalized_on_l1: entry.finalized_on_l1,
        hash: entry.hash.clone(),
        kind: kind_text(entry.kind).into(),
        network_id: network_code(entry.network).into(),
        not_found_count: entry.not_found_count.map(u32::try_from).transpose().ok()?,
        origin: entry.origin.map(|ActivityOrigin::Wallet| "wallet".into()),
        relay: entry.relay.as_ref().map(relay_json),
        seen_on_chain: entry.seen_on_chain,
        status: status_text(entry.status).into(),
        submitted_at: entry.submitted_at,
        submitted_price: entry.submitted_price.as_ref().map(price_json),
        summary: entry.summary.clone(),
        token: entry.token.clone(),
        token_address: entry.token_address.clone(),
        user_fee: entry.user_fee.as_ref().map(user_fee_json),
    })
}

fn sync_in(sync: &[SyncRecord], account_id: &str) -> Option<(u64, bool)> {
    let record = sync.iter().find(|record| record.account_id == account_id)?;
    Some((record.synced_at, record.unavailable))
}

fn mark(sync: &mut Vec<SyncRecord>, account_id: &str, now_ms: u64, unavailable: bool) {
    sync.retain(|record| record.account_id != account_id);
    sync.push(SyncRecord {
        account_id: account_id.into(),
        synced_at: now_ms,
        unavailable,
    });
    let excess = sync.len().saturating_sub(MAX_SYNC_SCOPES);
    sync.drain(..excess);
}

impl ActivityLog<'_> {
    /// One scope's rows, newest first.
    pub fn scope(&mut self, account_id: &str) -> Vec<ActivityEntry> {
        self.scope_synced(account_id).0
    }

    /// The scope's last history read: `(synced_at, unavailable)`.
    pub fn sync_of(&mut self, account_id: &str) -> Option<(u64, bool)> {
        sync_in(&self.load_scope(account_id).1, account_id)
    }

    /// [`Self::scope`] and [`Self::sync_of`] from one read of the log.
    pub fn scope_synced(&mut self, account_id: &str) -> (Vec<ActivityEntry>, Option<(u64, bool)>) {
        let (rows, sync) = self.load_scope(account_id);
        let rows = newest_first(rows).iter().filter_map(typed).collect();
        (rows, sync_in(&sync, account_id))
    }

    /// `mergeActivity(local, onChain)` into the scope, then `markHistorySynced`; returns the
    /// merged rows newest first, every one, though the scope keeps only its best 200. Rows that fail validation are dropped, never stored.
    pub fn merge(
        &mut self,
        account_id: &str,
        on_chain: &[ActivityEntry],
        now_ms: u64,
    ) -> Vec<ActivityEntry> {
        let mut log = self.load_log();
        let local: Vec<ActivityEntry> = log
            .scopes
            .get(account_id)
            .map(|entries| entries.iter().filter_map(typed).collect())
            .unwrap_or_default();
        let local = without_planted_rows(local);
        let merged = merge_activity(&local, on_chain);
        // `scopeSnapshot` then `withinScopeLimit`; the caller still gets every merged row.
        let mut rows: Vec<Entry> = merged
            .iter()
            .rev()
            .filter(|entry| entry.account_id == account_id)
            .filter_map(stored)
            .collect();
        retention::keep_best(&mut rows, MAX_ENTRIES_PER_SCOPE);
        log.scopes.insert(account_id.to_string(), rows);
        retention::within_scope_limit(&mut log.scopes, account_id);
        mark(&mut log.sync, account_id, now_ms, false);
        self.save_log(&log);
        merged
    }

    /// No history lane answered: keep the rows and record the failed read (retried after 60 s).
    pub fn mark_unavailable(&mut self, account_id: &str, now_ms: u64) {
        let mut log = self.load_log();
        mark(&mut log.sync, account_id, now_ms, true);
        self.save_log(&log);
    }
}
