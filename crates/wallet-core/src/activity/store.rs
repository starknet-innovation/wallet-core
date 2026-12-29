//! `activity.v1.json`, next to the vault: `{version: 1, scopes: {"<networkId>:<address>":
//! [entry…]}, sync: [..]}`, where an entry is the extension's `ActivityEntry` field for field and
//! a scope is the account record id (`activity_account_id`). It is the wallet's ONE activity log:
//! transactions this wallet submitted and on-chain history rows (`feed.rs`) live in the same
//! scope, with the history reads' bookkeeping in `sync`. The core owns the file's contents; the
//! host only stores it, through `Storage`, under `ACTIVITY_FILE`.
//!
//! Rules mirror `packages/features/transactions/src/activity/activity.ts` and
//! `tx-observation.ts` (whose policy is `observation.rs`): entries are validated on read (invalid
//! ones are dropped), at most 200 per scope and 50 scopes (`retention.rs`: owed rows first, then the
//! newest), de-duplicated by numeric hash,
//! status moves forward only (`monotonicTxStatus`), and three consecutive not-found answers make
//! a watched entry `rejected` only if the wallet saw it on chain and it is not `accepted`
//! (`disappearedOutcome`). An `accepted` or `preconfirmed` entry that turns `rejected` or
//! `reverted` owes one failure notice (`owesNotice`). A file that cannot be read as version 1 is
//! never overwritten blind: it is renamed `activity.v1.corrupt-<n>.json` (`Storage::rename`) and
//! the store starts empty; if it cannot be renamed, every write is refused until it can. Writes
//! are `Storage::write`, which is atomic.
//!
//! The log is an `ActivityLog` over the host's storage. Every operation is one read-modify-write
//! of the file, so a wallet keeps one log per file and serialises every call on it (mobile holds
//! a process-wide lock); `&mut self` on every method is that contract. Deleting the files (the
//! log and any set-aside copies) when a wallet is removed is the host's, since `Storage` has no
//! delete: they are `ACTIVITY_FILE` and the names starting with `CORRUPT_FILE_PREFIX`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{observation, retention};
use crate::felt;
use crate::history::activity_rules::{
    is_recorded_token_address, parse_direction, relay_execution, submitted_price, transaction_fee,
    user_fee,
};
use crate::host::Storage;
use crate::js::num::utf16_len;
use crate::send::judge::{Observation, TxStatus};
use crate::Felt;

/// The log's storage key.
pub const ACTIVITY_FILE: &str = "activity.v1.json";
/// Where an unreadable log is set aside: this, then `<n>.json` for the first free `n` below 1000.
pub const CORRUPT_FILE_PREFIX: &str = "activity.v1.corrupt-";
pub(super) const MAX_ENTRIES_PER_SCOPE: usize = 200;
pub(super) const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_TEXT: usize = 200;
/// `NOT_FOUND_FAILURE_THRESHOLD` in `tx-observation.ts`.
pub const NOT_FOUND_FAILURE_THRESHOLD: u32 = 3;

/// One stored entry, the extension's `ActivityEntry` shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub account_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<String>,
    /// `chargedFeeRead` (A21): `true` only, kept as read; the core never sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charged_fee_read: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterparty: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_notice: Option<String>,
    /// `feePaid`, as stored (`transaction_fee` judges it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_paid: Option<serde_json::Value>,
    /// `feePayer` (`"sponsor"` only), `relay` and `userFee` are judged as `isActivityEntry` does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_payer: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "finalizedOnL1"
    )]
    pub finalized_on_l1: Option<bool>,
    pub hash: String,
    pub kind: String,
    pub network_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_found_count: Option<u32>,
    /// `"wallet"` only on rows this wallet recorded for its own submission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<serde_json::Value>,
    /// `seenOnChain`: a status read returned a real finality for this hash. Absent on rows
    /// written before it, which read their status instead (`wasSeenOnChain`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seen_on_chain: Option<bool>,
    pub status: String,
    pub submitted_at: u64,
    /// `submittedPrice`, as stored (`submitted_price` judges it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitted_price: Option<serde_json::Value>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_fee: Option<serde_json::Value>,
}

#[derive(Serialize, Deserialize)]
struct File {
    version: u32,
    scopes: BTreeMap<String, Vec<serde_json::Value>>,
    /// History-read bookkeeping per scope (`markHistorySynced`); absent in older files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sync: Vec<serde_json::Value>,
}

/// One scope's last history read (`activity.ts` sync record).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncRecord {
    pub account_id: String,
    pub synced_at: u64,
    pub unavailable: bool,
}

/// The whole log as read: scopes and sync records, both validated.
#[derive(Default)]
pub(super) struct Log {
    pub scopes: BTreeMap<String, Vec<Entry>>,
    pub sync: Vec<SyncRecord>,
}

pub use super::observation::monotonic;
pub use crate::history::activity_rules::{kind_text, parse_kind, parse_status, status_text};

fn detail_ok(value: &Option<String>) -> bool {
    value
        .as_ref()
        .is_none_or(|text| !text.is_empty() && utf16_len(text) <= MAX_TEXT)
}

// `isActivityEntry`.
pub(super) fn valid(entry: &Entry, scope: &str) -> bool {
    let network_ok = matches!(entry.network_id.as_str(), "SN_MAIN" | "SN_SEPOLIA");
    let account_ok = entry
        .account_id
        .split_once(':')
        .is_some_and(|(network, address)| {
            network == entry.network_id && felt::parse_non_zero(address).is_some()
        });
    network_ok
        && account_ok
        && entry.account_id == scope
        && felt::parse(&entry.hash).is_some()
        && parse_kind(&entry.kind).is_some()
        && parse_status(&entry.status).is_some()
        && !entry.summary.is_empty()
        && utf16_len(&entry.summary) <= MAX_TEXT
        && detail_ok(&entry.amount)
        && detail_ok(&entry.counterparty)
        && detail_ok(&entry.token)
        && entry
            .direction
            .as_deref()
            .is_none_or(|direction| parse_direction(direction).is_some())
        && is_recorded_token_address(entry.token_address.as_deref(), entry.token.as_deref())
        && entry
            .failure_notice
            .as_deref()
            .is_none_or(|notice| matches!(notice, "pending" | "delivered"))
        && entry
            .fee_paid
            .as_ref()
            .is_none_or(|fee| transaction_fee(fee).is_some())
        && [(&entry.fee_payer, "sponsor"), (&entry.origin, "wallet")]
            .iter()
            .all(|(field, only)| field.as_deref().is_none_or(|text| text == *only))
        && entry.user_fee.iter().all(|fee| user_fee(fee).is_some())
        && entry
            .relay
            .iter()
            .all(|relay| entry.status == "pending" && relay_execution(relay).is_some())
        && entry
            .submitted_price
            .as_ref()
            .is_none_or(|p| submitted_price(p).is_some())
        && entry.submitted_at < (1u64 << 53)
        && entry.charged_fee_read != Some(false)
}

// The first free `activity.v1.corrupt-<n>.json` takes the file. A slot whose read fails counts
// as taken, so an existing copy is never replaced. Whether the file was moved.
fn quarantine(storage: &dyn Storage) -> bool {
    (0..1000)
        .map(|n| format!("{CORRUPT_FILE_PREFIX}{n}.json"))
        .find(|target| matches!(storage.read(target), Ok(None)))
        .is_some_and(|target| storage.rename(ACTIVITY_FILE, &target).is_ok())
}

/// The wallet's activity log in the host's storage. See the module docs for the locking
/// contract.
pub struct ActivityLog<'a> {
    storage: &'a dyn Storage,
    /// The last load found a file it could neither read nor set aside; saving would destroy it.
    pub(super) stuck: bool,
}

impl<'a> ActivityLog<'a> {
    /// The log stored under `ACTIVITY_FILE` in `storage`.
    pub fn new(storage: &'a dyn Storage) -> Self {
        Self {
            storage,
            stuck: false,
        }
    }

    /// Reads the log; an unreadable file is quarantined and reads as empty. When it cannot be set
    /// aside either, it also reads as empty and every save is refused until a load succeeds.
    pub(super) fn load_log(&mut self) -> Log {
        self.stuck = false;
        let storage = self.storage;
        // No file reads as empty; a file that cannot be read is set aside like an invalid one. The
        // size bound is checked on the bytes read, since `Storage` reports no size first.
        let bytes = match storage.read(ACTIVITY_FILE) {
            Ok(None) => return Log::default(),
            Ok(Some(bytes)) => Some(bytes),
            Err(_) => None,
        };
        let parsed = bytes
            .filter(|bytes| bytes.len() as u64 <= MAX_FILE_BYTES)
            .and_then(|bytes| serde_json::from_slice::<File>(&bytes).ok())
            .filter(|parsed| parsed.version == 1);
        let Some(parsed) = parsed else {
            self.stuck = !quarantine(storage);
            return Log::default();
        };
        let sync = parsed
            .sync
            .into_iter()
            .filter_map(|value| serde_json::from_value::<SyncRecord>(value).ok())
            .filter(|record| record.synced_at < (1u64 << 53))
            .collect();
        let scopes = parsed
            .scopes
            .into_iter()
            .map(|(scope, values)| {
                let entries = values
                    .into_iter()
                    .filter_map(super::relay::read_entry)
                    .filter(|entry| valid(entry, &scope))
                    .collect();
                (scope, entries)
            })
            .collect();
        Log { scopes, sync }
    }

    /// Writes the whole log (`Storage::write`, atomic).
    pub(super) fn save_log(&mut self, log: &Log) -> bool {
        self.save_keeping(log, None)
    }

    /// `save_log`, trimmed to what a load reads (`retention::within_byte_budget`), never dropping
    /// `kept` (`(scope, hash)`). A log that still does not fit is not written.
    pub(super) fn save_keeping(&mut self, log: &Log, kept: Option<(&str, &str)>) -> bool {
        if self.stuck {
            return false;
        }
        let Some(body) = retention::fitted(&log.scopes, &log.sync, kept) else {
            return false;
        };
        self.storage.write(ACTIVITY_FILE, &body).is_ok()
    }
}

/// The file's bytes.
pub(super) fn encode(
    scopes: &BTreeMap<String, Vec<Entry>>,
    sync: &[SyncRecord],
) -> Option<Vec<u8>> {
    let file = File {
        version: 1,
        sync: sync
            .iter()
            .filter_map(|record| serde_json::to_value(record).ok())
            .collect(),
        scopes: scopes
            .iter()
            .map(|(scope, entries)| {
                let values = entries
                    .iter()
                    .filter_map(|entry| serde_json::to_value(entry).ok())
                    .collect();
                (scope.clone(), values)
            })
            .collect(),
    };
    serde_json::to_vec(&file).ok()
}

impl ActivityLog<'_> {
    /// Records a new entry (status `pending`). An entry whose hash is already recorded in the scope
    /// is kept as it is. Returns whether the file now holds the entry.
    pub fn record(&mut self, entry: Entry) -> bool {
        let mut log = self.load_log();
        let scopes = &mut log.scopes;
        let scope = entry.account_id.clone();
        if !valid(&entry, &scope) {
            return false;
        }
        let Some(hash) = felt::parse(&entry.hash) else {
            return false;
        };
        let entries = scopes.entry(scope).or_default();
        if entries.iter().any(|e| felt::parse(&e.hash) == Some(hash)) {
            return true;
        }
        // `entriesAfterRecord`: the scope's best other rows, then this one.
        if entries.len() >= MAX_ENTRIES_PER_SCOPE {
            retention::keep_best(entries, MAX_ENTRIES_PER_SCOPE - 1);
        }
        let kept = (entry.account_id.clone(), entry.hash.clone());
        entries.push(entry);
        retention::within_scope_limit(scopes, &kept.0);
        self.save_keeping(&log, Some((&kept.0, &kept.1)))
    }

    /// Removes the scope's entries for `hash`: a write the wallet gateway refused before any node
    /// saw it (`PlanHost::drop_pending`). Returns whether any was removed and saved.
    pub fn forget(&mut self, account_id: &str, hash: &Felt) -> bool {
        let mut log = self.load_log();
        let Some(entries) = log.scopes.get_mut(account_id) else {
            return false;
        };
        let before = entries.len();
        entries.retain(|e| felt::parse(&e.hash).as_ref() != Some(hash));
        entries.len() < before && self.save_log(&log)
    }

    /// Folds one status observation into every entry for `hash` (`reconciledOutcome`; a multi-leg
    /// transaction is stored as one row per leg) and returns the first entry's resulting status, or
    /// `None` when no such entry exists.
    pub fn observe(
        &mut self,
        account_id: &str,
        hash: &Felt,
        observation: Observation,
    ) -> Option<TxStatus> {
        let mut log = self.load_log();
        let scopes = &mut log.scopes;
        let mut result = None;
        for entry in scopes
            .get_mut(account_id)?
            .iter_mut()
            .filter(|e| e.relay.is_none() && felt::parse(&e.hash).as_ref() == Some(hash))
        {
            let Some(status) = observe_entry(entry, observation) else {
                continue;
            };
            result.get_or_insert(status);
        }
        if result.is_some() && observation != Observation::Unknown {
            self.save_log(&log);
        }
        result
    }

    /// Retires the scope's unresolved entries that outlived their observation window
    /// (`expiredObservations` + `retiredOutcome`): each keeps its status and gains one pending
    /// notice. Returns how many were retired.
    pub fn retire_expired(&mut self, account_id: &str, now_ms: u64) -> usize {
        let mut log = self.load_log();
        let Some(entries) = log.scopes.get_mut(account_id) else {
            return 0;
        };
        let mut retired = 0;
        for entry in entries.iter_mut() {
            let Some(status) = parse_status(&entry.status) else {
                continue;
            };
            if observation::is_expired(
                status,
                entry.failure_notice.is_some(),
                entry.submitted_at,
                now_ms,
            ) {
                entry.failure_notice = Some("pending".into());
                retired += 1;
            }
        }
        if retired > 0 && !self.save_log(&log) {
            return 0;
        }
        retired
    }

    /// `takeFailureNotices`: the scope's entries owing a notice (at most `MAX_ALERTS_PER_DRAIN`),
    /// marked delivered in the same write so each notice is handed out once. Nothing is returned
    /// unless that write lands.
    pub fn take_failure_notices(&mut self, account_id: &str) -> Vec<Entry> {
        let mut log = self.load_log();
        let Some(entries) = log.scopes.get_mut(account_id) else {
            return Vec::new();
        };
        let mut taken = Vec::new();
        for entry in entries.iter_mut() {
            if taken.len() == observation::MAX_ALERTS_PER_DRAIN {
                break;
            }
            if entry.failure_notice.as_deref() == Some("pending") {
                taken.push(entry.clone());
                entry.failure_notice = Some("delivered".into());
            }
        }
        if taken.is_empty() || !self.save_log(&log) {
            return Vec::new();
        }
        taken
    }

    /// Entries for one account scope, newest first.
    pub fn list(&mut self, account_id: &str) -> Vec<Entry> {
        let mut entries = self
            .load_log()
            .scopes
            .remove(account_id)
            .unwrap_or_default();
        entries.reverse();
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.submitted_at));
        entries
    }
}

enum ObservationState {
    Watching { status: TxStatus, misses: u32 },
    Terminal(TxStatus),
}

// One entry's share of `observe`; `None` when its stored status does not parse.
fn observe_entry(entry: &mut Entry, observation: Observation) -> Option<TxStatus> {
    let status = parse_status(&entry.status)?;
    let finalized = entry.finalized_on_l1.unwrap_or(false);
    let state = if observation::tier(status, finalized).is_some() {
        ObservationState::Watching {
            status,
            misses: entry.not_found_count.unwrap_or(0),
        }
    } else {
        ObservationState::Terminal(status)
    };
    let next = match (state, observation) {
        (ObservationState::Terminal(status), _)
        | (ObservationState::Watching { status, .. }, Observation::Unknown) => return Some(status),
        (ObservationState::Watching { status, misses }, Observation::NotFound) => {
            let misses = misses.saturating_add(1);
            entry.not_found_count = Some(misses);
            // A never-seen hash is as likely a lagging node as a drop, and an accepted one's
            // not-found is a node behind: neither is declared gone (audit #247, Sherlock 212).
            let seen = entry.seen_on_chain == Some(true)
                || matches!(status, TxStatus::Preconfirmed | TxStatus::Accepted);
            if misses >= NOT_FOUND_FAILURE_THRESHOLD && seen && status != TxStatus::Accepted {
                TxStatus::Rejected
            } else {
                status
            }
        }
        (
            ObservationState::Watching {
                status: current, ..
            },
            Observation::Found {
                status,
                finalized_on_l1,
                seen,
                ..
            },
        ) => {
            entry.not_found_count = Some(0);
            if seen {
                entry.seen_on_chain = Some(true);
            }
            entry.finalized_on_l1 = Some(finalized || finalized_on_l1);
            monotonic(current, status)
        }
    };
    // `owesNotice`: the journey moved on from an accepted or preconfirmed answer, so a later
    // failure interrupts the person, once.
    if entry.failure_notice.is_none()
        && matches!(status, TxStatus::Accepted | TxStatus::Preconfirmed)
        && matches!(next, TxStatus::Rejected | TxStatus::Reverted)
    {
        entry.failure_notice = Some("pending".into());
    }
    entry.status = status_text(next).into();
    Some(next)
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
