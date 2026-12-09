//! Messages signed for relay: the extension's `relay-signatures.ts`. A SNIP-9 outside execution
//! the wallet signed for a site or a gasless relayer is not a transaction (the wallet never sees
//! a submission or a hash), so it is kept apart from the activity log, in its own file of one JSON
//! array, with only what was signed and what the chain has since shown:
//!
//! - `signed`: no on-chain evidence yet; it may still be relayed.
//! - `nonce-used`: the account reports the nonce used, so the message can no longer run. That
//!   does not prove this message ran: the site chose the nonce.
//! - `expired`: at a block whose timestamp passed the deadline the nonce was still unused.
//!
//! Plain public data outside the vault, kept to the newest [`MAX_RELAY_SIGNATURES`] across every
//! account. A record the extension would not accept is dropped, on read and on write alike. The
//! status reads are `relay_status`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::history::activity_rules::MAX_ACTIVITY_TIMESTAMP_MS;
use crate::history::explorer::is_account_id_for_network;
use crate::host::Storage;
use crate::js::felt::{is_stark_field_element, same_felt};
use crate::send::invoke::activity_origin;
use crate::{Error, NetworkId};

/// `MAX_RELAY_SIGNATURES`: most records kept across every account; the newest survive.
pub const MAX_RELAY_SIGNATURES: usize = 100;

/// `Number.MAX_SAFE_INTEGER`, the largest deadline a record keeps.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// `RelaySignatureStatus`: what the chain has shown about a signed message so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RelayStatus {
    Signed,
    NonceUsed,
    Expired,
}

/// The message layout: `"1"` for v1 (`calls`), `"2"` for v2 (`Calls`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayRevision {
    #[serde(rename = "1")]
    V1,
    #[serde(rename = "2")]
    V2,
}

/// The fee the person signed when the message pays the network fee in a token (a gasless send).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayUserFee {
    /// Base units, `^[1-9][0-9]{0,77}$`.
    pub amount: String,
    pub decimals: u8,
    /// The token's label, `^[A-Za-z0-9.]{1,32}$`.
    pub token: String,
}

/// `RelaySignature`: one outside execution signed in this wallet, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelaySignature {
    pub account_id: String,
    pub call_count: u32,
    /// Whether the account family's nonce view is known to answer for this message; when not,
    /// the record stays `signed` and is never read.
    pub checkable: bool,
    /// The last status read attempt, in ms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<u64>,
    /// Unix seconds; absent when the message set no practical deadline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execute_before: Option<u64>,
    pub message_hash: String,
    pub network_id: String,
    pub nonce: String,
    /// The requesting site, cut as activity origins are (`activityOrigin`).
    pub origin: String,
    pub revision: RelayRevision,
    pub signed_at: u64,
    pub status: RelayStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_fee: Option<RelayUserFee>,
}

/// `RelaySignatureInput`: what a signing path hands over; the status and times are the log's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaySignatureInput {
    pub account_id: String,
    pub call_count: usize,
    pub checkable: bool,
    pub execute_before: Option<u64>,
    pub message_hash: String,
    pub network_id: String,
    pub nonce: String,
    pub origin: String,
    pub revision: RelayRevision,
    pub user_fee: Option<RelayUserFee>,
}

// `isTimestamp`: a whole number of ms from 0 to the last instant a `Date` holds.
fn is_timestamp(ms: u64) -> bool {
    ms <= MAX_ACTIVITY_TIMESTAMP_MS
}

fn is_user_fee(fee: &RelayUserFee) -> bool {
    let amount = fee.amount.as_bytes();
    amount.first().is_some_and(|b| (b'1'..=b'9').contains(b))
        && amount.len() <= 78
        && amount.iter().all(u8::is_ascii_digit)
        && fee.decimals <= 36
        && (1..=32).contains(&fee.token.len())
        && fee
            .token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.')
}

impl RelaySignature {
    /// `isRelaySignature` over a record the types already shaped.
    pub fn is_valid(&self) -> bool {
        let origin = self.origin.encode_utf16().count();
        NetworkId::from_catalog_id(&self.network_id)
            .is_some_and(|network| is_account_id_for_network(&self.account_id, network))
            && self.call_count <= 1_000
            && self.checked_at.is_none_or(is_timestamp)
            && self.execute_before.is_none_or(|s| s <= MAX_SAFE_INTEGER)
            && is_stark_field_element(&self.message_hash)
            && is_stark_field_element(&self.nonce)
            && (1..=80).contains(&origin)
            && is_timestamp(self.signed_at)
            && self.user_fee.as_ref().is_none_or(is_user_fee)
    }

    /// `isRelaySignature` over stored JSON: exact keys, and no `null` where the extension would
    /// read `undefined`.
    pub fn from_json(value: &Value) -> Option<Self> {
        let nulls = |value: &Value| {
            value
                .as_object()
                .is_some_and(|object| object.values().any(Value::is_null))
        };
        if nulls(value) || value.get("userFee").is_some_and(nulls) {
            return None;
        }
        let row: Self = serde_json::from_value(value.clone()).ok()?;
        row.is_valid().then_some(row)
    }

    fn in_scope(&self, account_id: &str, network_id: &str) -> bool {
        self.account_id == account_id && self.network_id == network_id
    }

    fn same_message(&self, other: &Self) -> bool {
        self.in_scope(&other.account_id, &other.network_id)
            && same_felt(&self.message_hash, &other.message_hash)
    }
}

// Only chain evidence moves a status, and never back: an expiry read at a past block cannot
// undo an execution the account reports.
fn next_status(current: RelayStatus, read: RelayStatus) -> RelayStatus {
    match (read, current) {
        (RelayStatus::NonceUsed, _) => RelayStatus::NonceUsed,
        (RelayStatus::Expired, RelayStatus::Signed) => RelayStatus::Expired,
        _ => current,
    }
}

fn newest_first(rows: &mut [RelaySignature]) {
    rows.sort_by_key(|row| std::cmp::Reverse(row.signed_at));
}

/// The relay log over the host's storage, in `file` (the extension's `bramble:relay-signatures`).
/// A missing or unreadable file reads as empty; only a storage failure is an error, which a
/// site's signing path absorbs and a gasless send refuses on.
pub struct RelaySignatureLog<'a> {
    pub storage: &'a dyn Storage,
    pub file: &'a str,
}

impl RelaySignatureLog<'_> {
    fn read(&self) -> Result<Vec<RelaySignature>, Error> {
        let Some(bytes) = self.storage.read(self.file)? else {
            return Ok(Vec::new());
        };
        let Ok(Value::Array(rows)) = serde_json::from_slice::<Value>(&bytes) else {
            return Ok(Vec::new());
        };
        Ok(rows.iter().filter_map(RelaySignature::from_json).collect())
    }

    fn write(&self, rows: &[RelaySignature]) -> Result<(), Error> {
        let body = serde_json::to_vec(rows).map_err(|_| Error::storage("relay signatures"))?;
        self.storage.write(self.file, &body)
    }

    /// `list`: one account's records on one network, newest first.
    pub fn list(&self, account_id: &str, network_id: &str) -> Result<Vec<RelaySignature>, Error> {
        let mut rows: Vec<_> = self
            .read()?
            .into_iter()
            .filter(|row| row.in_scope(account_id, network_id))
            .collect();
        newest_first(&mut rows);
        Ok(rows)
    }

    /// `record`: files a signed message at `now_ms`, its origin cut as activity origins are.
    /// The same message signed again (same account, network and hash by value) replaces its row
    /// but keeps the chain evidence already on it. Input the extension would drop is not stored.
    /// Whether the row is in the log afterwards (`recordRequiredRelaySignature`'s check).
    pub fn record(&self, input: RelaySignatureInput, now_ms: u64) -> Result<bool, Error> {
        let next = RelaySignature {
            account_id: input.account_id,
            call_count: u32::try_from(input.call_count).unwrap_or(u32::MAX),
            checkable: input.checkable,
            checked_at: None,
            execute_before: input.execute_before,
            message_hash: input.message_hash,
            network_id: input.network_id,
            nonce: input.nonce,
            origin: activity_origin(&input.origin),
            revision: input.revision,
            signed_at: now_ms,
            status: RelayStatus::Signed,
            user_fee: input.user_fee,
        };
        if !next.is_valid() {
            return Ok(false);
        }
        let mut rows = self.read()?;
        let kept = match rows.iter().find(|row| row.same_message(&next)) {
            Some(previous) => RelaySignature {
                checked_at: previous.checked_at,
                status: previous.status,
                ..next
            },
            None => next,
        };
        rows.retain(|row| !row.same_message(&kept));
        rows.push(kept.clone());
        newest_first(&mut rows);
        rows.truncate(MAX_RELAY_SIGNATURES);
        self.write(&rows)?;
        Ok(rows.iter().any(|row| row.same_message(&kept)))
    }

    /// `updateStatuses`: applies status reads (by message hash, any spelling) to one scope's
    /// records at `checked_at`. `nonce-used` is final, `expired` yields only to it, and `signed`
    /// changes nothing but the check time. Returns the scope's records, newest first.
    pub fn update_statuses(
        &self,
        account_id: &str,
        network_id: &str,
        reads: &[(String, RelayStatus)],
        checked_at: u64,
    ) -> Result<Vec<RelaySignature>, Error> {
        let mut rows = self.read()?;
        for row in rows
            .iter_mut()
            .filter(|row| row.in_scope(account_id, network_id))
        {
            let read = reads
                .iter()
                .find(|(hash, _)| same_felt(hash, &row.message_hash));
            if let (Some((_, read)), true) = (read, is_timestamp(checked_at)) {
                row.status = next_status(row.status, *read);
                row.checked_at = Some(checked_at);
            }
        }
        self.write(&rows)?;
        rows.retain(|row| row.in_scope(account_id, network_id));
        newest_first(&mut rows);
        Ok(rows)
    }
}

#[cfg(test)]
#[path = "relay_signatures_tests.rs"]
mod tests;
