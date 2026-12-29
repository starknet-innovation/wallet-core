//! The history-read cadence over the wallet's one activity log (`activity/feed.rs`):
//! `activity-ops.ts handleActivity` (the "due" rules and the merge/mark-synced order) and
//! `starkscan-wallet.ts createExplorerFirstHistory` (Starkscan first when permitted, the RPC scan
//! otherwise). Rows and sync records live in the core's `activity.v1.json` beside the
//! transactions this wallet submitted, reached through the caller's `ActivityLog`; the host
//! never interprets activity. Scopes are account record ids (`activity_account_id`).

use super::activity::{is_activity_entry, ActivityEntry, TransferDirection, TxStatus};
use super::activity_rules::without_planted_rows;
use super::explorer::is_account_id_for_network;
use super::starkscan::{cooldown_ms, transfers_request, transfers_to_activity};
use super::HistoryPolicy;
use crate::activity::ActivityLog;
use crate::js::num::is_safe_integer;
use crate::portfolio::model::TokenConfig;
use crate::portfolio::wire::{HttpOutcome, HttpRequest};
use crate::rpc::{Request, Response, MAX_RESPONSE_BYTES};
use crate::send::judge::{self, Observation};
use crate::send::rpc_bodies;
use crate::{felt, Felt, NetworkId};

const HISTORY_FRESH_MS: f64 = 5.0 * 60_000.0;
const HISTORY_RETRY_MS: f64 = 60_000.0;

/// One account's feed on one network.
#[derive(Debug, Clone, PartialEq)]
pub struct ActivityView {
    pub entries: Vec<ActivityEntry>,
    pub history_unavailable: bool,
}

/// The history reads over the wallet's activity log, each given the log it reads and writes.
/// Only Starkscan's cooldown (`retryAt`, in memory in the extension too) lives here, so a wallet
/// keeps one per launch. A wallet that shares one across threads wraps it in its own lock.
#[derive(Debug)]
pub struct ActivityBook {
    retry_at: f64,
    policy: HistoryPolicy,
}

fn scoped(account_id: &str, network: NetworkId) -> bool {
    is_account_id_for_network(account_id, network)
}

/// Merges `on_chain` into the scope and marks it synced; an unscoped id or a bad clock writes
/// nothing and returns the scope as saved.
fn merged_view(
    log: &mut ActivityLog<'_>,
    account_id: &str,
    network: NetworkId,
    on_chain: &[ActivityEntry],
    now_ms: f64,
) -> ActivityView {
    let entries = match stamp(now_ms).filter(|_| scoped(account_id, network)) {
        Some(now) => log.merge(account_id, on_chain, now),
        None => log.scope(account_id),
    };
    ActivityView {
        entries,
        history_unavailable: false,
    }
}

/// A history page's rows waiting on one status read per new outgoing leg
/// (`withRevertedChainLegs`, #656). A reverted transaction still pays its fee, and that payment
/// is a Transfer from the account, so an outgoing leg alone does not show the send succeeded:
/// each outgoing accepted row whose hash the scope does not already hold is read once, before it
/// is stored, and a row the read shows reverted is stored reverted. Incoming legs are never read
/// (a reverted transaction emits no event but its sender's fee). A read that fails or does not
/// answer leaves its rows as found.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingMerge {
    account_id: String,
    network: NetworkId,
    rows: Vec<ActivityEntry>,
    reads: Vec<Felt>,
    now_ms: f64,
}

fn outgoing_accepted(row: &ActivityEntry) -> bool {
    row.direction == Some(TransferDirection::Out) && row.status == TxStatus::Accepted
}

impl PendingMerge {
    fn new(
        log: &mut ActivityLog<'_>,
        account_id: String,
        network: NetworkId,
        rows: Vec<ActivityEntry>,
        now_ms: f64,
    ) -> Self {
        let mut reads: Vec<Felt> = Vec::new();
        if scoped(&account_id, network) {
            // As the extension does, a planted row (audit #163) never counts as known.
            let known: Vec<Felt> = without_planted_rows(log.scope(&account_id))
                .iter()
                .filter_map(|e| felt::parse(&e.hash))
                .collect();
            for hash in rows
                .iter()
                .filter(|row| outgoing_accepted(row))
                .filter_map(|row| felt::parse(&row.hash))
            {
                if !known.contains(&hash) && !reads.contains(&hash) {
                    reads.push(hash);
                }
            }
        }
        Self {
            account_id,
            network,
            rows,
            reads,
            now_ms,
        }
    }

    /// One `starknet_getTransactionStatus` per new outgoing leg, ids from 1; empty when there is
    /// none, and the host finishes with no replies. Each is optional: a failed POST is answered
    /// with an empty body, never failing the batch, so the rows are stored as found (the
    /// extension's `.catch(() => ({}))`).
    pub fn requests(&self) -> Vec<Request> {
        self.reads
            .iter()
            .zip(1u64..)
            .map(|(hash, id)| {
                let body = rpc_bodies::transaction_status(id, hash);
                Request::optional(id, body, MAX_RESPONSE_BYTES)
            })
            .collect()
    }

    /// Merges the rows, those of a hash the replies show reverted stored reverted, and marks the
    /// scope synced. A missing, failed or unreadable reply changes nothing.
    pub fn finish(&self, log: &mut ActivityLog<'_>, responses: &[Response]) -> ActivityView {
        let reverted: Vec<Felt> = responses
            .iter()
            .filter_map(|reply| {
                let index = usize::try_from(reply.id).ok()?.checked_sub(1)?;
                let hash = self.reads.get(index)?;
                let answer = judge::answer(&reply.body, reply.id);
                matches!(
                    judge::status(answer),
                    Observation::Found {
                        status: TxStatus::Reverted,
                        ..
                    }
                )
                .then_some(*hash)
            })
            .collect();
        let rows: Vec<ActivityEntry> = self
            .rows
            .iter()
            .cloned()
            .map(|mut row| {
                if felt::parse(&row.hash).is_some_and(|hash| reverted.contains(&hash)) {
                    row.status = TxStatus::Reverted;
                }
                row
            })
            .collect();
        merged_view(log, &self.account_id, self.network, &rows, self.now_ms)
    }
}

/// A whole-millisecond clock reading, as the store keeps it; `None` for anything else.
fn stamp(now_ms: f64) -> Option<u64> {
    (is_safe_integer(now_ms) && now_ms >= 0.0).then_some(now_ms as u64)
}

impl ActivityBook {
    /// A book with no cooldown, reading Starkscan as `policy` says.
    pub fn new(policy: HistoryPolicy) -> Self {
        Self {
            retry_at: 0.0,
            policy,
        }
    }

    /// The saved feed for one scope (submitted and on-chain rows), newest first, with the last
    /// read's availability.
    pub fn cached(
        &self,
        log: &mut ActivityLog<'_>,
        account_id: String,
        network: NetworkId,
    ) -> ActivityView {
        if !scoped(&account_id, network) {
            return ActivityView {
                entries: Vec::new(),
                history_unavailable: false,
            };
        }
        let (entries, sync) = log.scope_synced(&account_id);
        ActivityView {
            entries,
            history_unavailable: sync.is_some_and(|(_, unavailable)| unavailable),
        }
    }

    /// `shouldScanHistory` with `refreshHistory`: forced, never synced, synced in the future,
    /// stale (5 min; 60 s after a failure), or a local row newer than the last sync.
    pub fn history_due(
        &self,
        log: &mut ActivityLog<'_>,
        account_id: String,
        network: NetworkId,
        force: bool,
        now_ms: f64,
    ) -> bool {
        let (entries, sync) = log.scope_synced(&account_id);
        let Some((synced_at, unavailable)) = sync else {
            return true;
        };
        let synced = synced_at as f64;
        let window = if unavailable {
            HISTORY_RETRY_MS
        } else {
            HISTORY_FRESH_MS
        };
        force
            || synced > now_ms
            || now_ms - synced >= window
            || (scoped(&account_id, network)
                && entries
                    .iter()
                    .any(|e| e.submitted_at as f64 > synced && e.submitted_at as f64 <= now_ms))
    }

    /// The Starkscan transfers request, or `None` to go straight to the RPC scan: not permitted
    /// (`explorer_allowed` is `explorerFallbackAllowed`), cooling down, or no tracked tokens.
    pub fn starkscan_request(
        &self,
        account_id: String,
        network: NetworkId,
        tracked: Vec<TokenConfig>,
        explorer_allowed: bool,
        now_ms: f64,
    ) -> Option<HttpRequest> {
        let tracked_here = tracked.iter().any(|t| t.network == network);
        let cooling = self.retry_at > now_ms;
        (explorer_allowed && tracked_here && !cooling && scoped(&account_id, network))
            .then(|| transfers_request(network, &account_id, &self.policy))
    }

    /// An answering page is authoritative: its rows wait in a `PendingMerge` for the status reads
    /// it asks, then are merged and the scope marked synced, even when empty. A failure returns
    /// `None` after recording the cooldown its outcome earns; the host then runs the scan.
    pub fn starkscan_apply(
        &mut self,
        log: &mut ActivityLog<'_>,
        account_id: String,
        network: NetworkId,
        tracked: Vec<TokenConfig>,
        outcome: HttpOutcome,
        now_ms: f64,
    ) -> Option<PendingMerge> {
        let tokens: Vec<TokenConfig> = tracked
            .into_iter()
            .filter(|t| t.network == network)
            .collect();
        match transfers_to_activity(
            &outcome,
            &account_id,
            network,
            &tokens,
            &self.policy,
            now_ms,
        ) {
            Some(rows) => {
                self.retry_at = 0.0;
                Some(PendingMerge::new(log, account_id, network, rows, now_ms))
            }
            None => {
                if let Some(cooldown) = cooldown_ms(&outcome, now_ms) {
                    self.retry_at = self.retry_at.max(now_ms + cooldown);
                }
                None
            }
        }
    }

    /// The rows of a finished RPC scan (`HistoryScan::finish`), waiting in a `PendingMerge` for
    /// the status reads it asks; finishing it merges them and marks the scope synced.
    pub fn scan_apply(
        &self,
        log: &mut ActivityLog<'_>,
        account_id: String,
        network: NetworkId,
        rows: Vec<ActivityEntry>,
        now_ms: f64,
    ) -> PendingMerge {
        let rows: Vec<ActivityEntry> = rows.into_iter().filter(is_activity_entry).collect();
        PendingMerge::new(log, account_id, network, rows, now_ms)
    }

    /// No lane answered: keep the log and mark the scope unavailable (retried after 60 s).
    pub fn mark_unavailable(
        &self,
        log: &mut ActivityLog<'_>,
        account_id: String,
        network: NetworkId,
        now_ms: f64,
    ) -> ActivityView {
        if let Some(now) = stamp(now_ms).filter(|_| scoped(&account_id, network)) {
            log.mark_unavailable(&account_id, now);
        }
        ActivityView {
            history_unavailable: true,
            ..self.cached(log, account_id, network)
        }
    }
}
