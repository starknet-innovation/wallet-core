//! The Activity screen's "Signed for relay" rows on mobile (the extension's `relay-rows.ts` and
//! `activity-ops.ts`'s `readRelaySignatures`): outside executions this device signed, listed
//! apart from the transaction feed and never filtered, sorted or exported as transactions. The
//! log is `activity::relay_signatures`; the chain reads are `wallet_core`'s
//! `activity::relay_status::RelayStatusRead`, run on Activity open or refresh only.
//!
//! The words are the extension's English, built here so neither app restates them.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use wallet_core::activity::relay_signatures::{RelaySignature, RelayStatus};
use wallet_core::activity::relay_status::RelayStatusRead;
use wallet_core::history::explorer::account_id_address;
use wallet_core::history::time::{format_utc_clock, format_utc_date};
use wallet_core::send::calls::format_token_amount;
use wallet_core::send::u256::U256;

use crate::activity::relay_signatures::with_relay_log;
use crate::felt;
use crate::rpc_request::{RpcRequest, RpcResponse};
use crate::wallet::WalletCore;

/// What the chain has shown about a signed message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RelaySignatureStatus {
    /// No evidence yet: a relayer may still submit it.
    Signed,
    /// Its nonce is used on chain, so it can no longer run (not proof that this message ran).
    NonceUsed,
    /// It passed its deadline unused and can no longer run.
    Expired,
}

/// One "Signed for relay" row, with the extension's words. An empty `valid_until` or `fee` (and
/// `signed`, for a time no date can show) is a line the row leaves out.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RelaySignatureRow {
    pub message_hash: String,
    /// The requesting site, cut as activity origins are; "Bramble" for a gasless send.
    pub origin: String,
    pub status: RelaySignatureStatus,
    /// Whether the row is read from chain (Argent and OpenZeppelin accounts).
    pub checkable: bool,
    pub call_count: u32,
    pub signed_at_ms: u64,
    /// Unix seconds; `None` when the message set no practical deadline.
    pub execute_before: Option<u64>,
    /// The word beside the site: "Nonce used on chain", "Expired", "Not seen on chain" or "Not
    /// tracked".
    pub status_text: String,
    /// The expansion's sentence about the status.
    pub note: String,
    /// When it was signed, `05 Sep 2026, 14:32 UTC`.
    pub signed: String,
    /// The deadline, in the same form.
    pub valid_until: String,
    /// The signed fee, `1.234567 USDC`.
    pub fee: String,
    /// The row's accessibility label, `Signed for <site>. <status>`.
    pub label: String,
}

// `when`: the UTC date and clock, either left out when it cannot be shown.
fn when(epoch_ms: u64) -> String {
    let ms = Some(epoch_ms as f64);
    [format_utc_date(ms), format_utc_clock(ms)]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ")
}

/// `relayRow`'s words for `record`.
pub(crate) fn relay_row(record: &RelaySignature) -> RelaySignatureRow {
    let (status, status_text, note) = match record.status {
        RelayStatus::NonceUsed => (
            RelaySignatureStatus::NonceUsed,
            "Nonce used on chain",
            "Its nonce is used on chain, so this request can no longer run. Bramble can't confirm it was this request that ran.",
        ),
        RelayStatus::Expired => (
            RelaySignatureStatus::Expired,
            "Expired",
            "It passed its deadline unused and can no longer run.",
        ),
        RelayStatus::Signed => (
            RelaySignatureStatus::Signed,
            if record.checkable {
                "Not seen on chain"
            } else {
                "Not tracked"
            },
            if !record.checkable {
                "Bramble can't check relayed requests for this account type."
            } else if record.execute_before.is_none() {
                "Not seen on chain yet. A relayer may still be able to submit it."
            } else {
                "Not seen on chain yet. A relayer may still be able to submit it until it expires."
            },
        ),
    };
    let fee = record.user_fee.as_ref().map_or_else(String::new, |fee| {
        U256::from_decimal(&fee.amount).map_or_else(String::new, |amount| {
            format!(
                "{} {}",
                format_token_amount(&amount, fee.decimals),
                fee.token
            )
        })
    });
    RelaySignatureRow {
        message_hash: record.message_hash.clone(),
        origin: record.origin.clone(),
        status,
        checkable: record.checkable,
        call_count: record.call_count,
        signed_at_ms: record.signed_at,
        execute_before: record.execute_before,
        status_text: status_text.into(),
        note: note.into(),
        signed: when(record.signed_at),
        valid_until: record
            .execute_before
            .map_or_else(String::new, |seconds| when(seconds.saturating_mul(1000))),
        fee,
        label: format!("Signed for {}. {status_text}", record.origin),
    }
}

/// The network spelling of an account id (`SN_SEPOLIA:0x…`).
fn network_id(account_id: &str) -> &str {
    account_id
        .split_once(':')
        .map_or("", |(network, _)| network)
}

fn listed(dir: &std::path::Path, account_id: &str) -> Vec<RelaySignature> {
    with_relay_log(dir, |log| log.list(account_id, network_id(account_id))).unwrap_or_default()
}

/// What a relay refresh needs next.
#[derive(Debug, uniffi::Enum)]
pub enum RelayRefreshStep {
    /// POST each request to an endpoint for the account's network (a failed POST answered with
    /// an empty body), and pass the replies to `answer`.
    Read { requests: Vec<RpcRequest> },
    /// The account's rows, newest first, with what the chain showed stored.
    Done { rows: Vec<RelaySignatureRow> },
}

/// One Activity refresh's chain reads for an account's due rows.
#[derive(uniffi::Object)]
pub struct RelaySignatureRefresh {
    dir: PathBuf,
    account_id: String,
    now_ms: u64,
    listed: Vec<RelaySignature>,
    read: Mutex<RelayStatusRead>,
}

#[uniffi::export]
impl RelaySignatureRefresh {
    /// The first reads to post.
    pub fn requests(&self) -> Vec<RpcRequest> {
        self.read
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .requests()
    }

    /// The replies to the last requests: more reads, or the rows once every read is in (what
    /// the chain showed is stored then, each read row stamped as checked at the refresh's time).
    pub fn answer(&self, responses: Vec<RpcResponse>) -> RelayRefreshStep {
        let mut read = self.read.lock().unwrap_or_else(PoisonError::into_inner);
        read.accept(&responses);
        if !read.is_done() {
            return RelayRefreshStep::Read {
                requests: read.requests(),
            };
        }
        let (account_id, network) = (&self.account_id, network_id(&self.account_id));
        let rows = with_relay_log(&self.dir, |log| {
            log.update_statuses(account_id, network, &read.reads(), self.now_ms)
        })
        .unwrap_or_else(|_| self.listed.clone());
        RelayRefreshStep::Done {
            rows: rows.iter().map(relay_row).collect(),
        }
    }
}

#[uniffi::export]
impl WalletCore {
    /// The account's "Signed for relay" rows, newest first, as stored (public data; no session
    /// needed). An unreadable log lists none.
    pub fn relay_signatures(&self, account_id: String) -> Vec<RelaySignatureRow> {
        listed(&self.data_dir, &account_id)
            .iter()
            .map(relay_row)
            .collect()
    }

    /// Activity's open or refresh, at `now_ms` (the host's wall clock): the chain reads for the
    /// account's due rows, or `None` when no row is due (then `relay_signatures` is current).
    pub fn relay_signature_refresh(
        &self,
        account_id: String,
        now_ms: u64,
    ) -> Option<Arc<RelaySignatureRefresh>> {
        let listed = listed(&self.data_dir, &account_id);
        let address = felt::parse(account_id_address(&account_id))?;
        let read = RelayStatusRead::new(&listed, &address, now_ms)?;
        Some(Arc::new(RelaySignatureRefresh {
            dir: self.data_dir.clone(),
            account_id,
            now_ms,
            listed,
            read: Mutex::new(read),
        }))
    }
}

#[cfg(test)]
#[path = "ffi_relay_signatures_tests.rs"]
mod tests;
