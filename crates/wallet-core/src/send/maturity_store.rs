//! The maturity store over `host::Storage`: the extension's `maturity-store.ts`, one JSON array of
//! rows under `MATURITY_FILE`, each the extension's stored row field for field
//! (`{accountId, networkId, poolAddress, state, ...}`), so the shape is the one the extension
//! keeps under `bramble:strk20-maturity`. Only the key differs, named like the core's other files.
//!
//! Rows are validated on read exactly as `isStoredMaturity` does, with one deliberate change: the
//! extension drops a row it cannot parse, so that scope reads clean and proving reopens. Here an
//! unparsable file, or a malformed row whose scope cannot be told, refuses every scope, and a
//! malformed row of a known scope refuses that scope (`StoreError::Unreadable`, read as
//! `MaturityRefusal::Stranded`). Malformed rows are kept as written; only the person's "Unlock
//! anyway" (`release_pending_write`) clears them. The core itself writes only rows that read back.
//!
//! Every mutation re-reads the file, compares, and writes it whole (`Storage::write` is atomic):
//! the comparison holds only under `MaturityHost`'s contract that nothing else touches the key in
//! between, the extension's one queued mutation.

use std::sync::Arc;

use serde_json::{json, Map, Value};

use super::maturity::{
    Claim, LiveSends, MaturityRecord, MaturityRefusal, MaturityScope, Route, SignedSubmission,
};
use crate::history::explorer::is_account_id_for_network;
use crate::host::Storage;
use crate::{felt, Felt, NetworkId};

/// The store's storage key.
pub const MATURITY_FILE: &str = "strk20-maturity.v1.json";
/// Where "Unlock anyway" sets an unreadable file aside (replacing an earlier one).
pub const UNREADABLE_FILE: &str = "strk20-maturity.v1.unreadable.json";
/// `MAX_RECORDS`: settled rows of other scopes past this are evicted, earliest written first.
pub const MAX_RECORDS: usize = 100;
/// `MAX_RELAY_CLAIM_SLOTS`.
pub const MAX_RELAY_CLAIM_SLOTS: usize = 64;
/// Longest file read; a longer one is unreadable.
const MAX_FILE_BYTES: usize = 4 * 1024 * 1024;
/// `Number.MAX_SAFE_INTEGER`: a block number past it is not one the extension stores.
pub(super) const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

const KNOWN_KEYS: [&str; 11] = [
    "acceptedBlock",
    "accountId",
    "networkId",
    "nonce",
    "poolAddress",
    // Written by an interim extension build (mc-wallet 661): tolerated and dropped on read.
    "proofBaseBlock",
    "route",
    "senderAddress",
    "state",
    "transactionHash",
    "writeOnceSlots",
];

/// Why the store could not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The file, or this scope's row, does not parse: the scope stays closed.
    #[error("maturity store unreadable")]
    Unreadable,
    /// The host's storage failed.
    #[error("maturity storage failed")]
    Storage,
    /// A record that would not read back (out-of-range block, slots out of order); nothing written.
    #[error("maturity record refused")]
    Invalid,
}

impl StoreError {
    /// The refusal a proof-bearing write ends with.
    pub fn refusal(self) -> MaturityRefusal {
        match self {
            Self::Unreadable => MaturityRefusal::Stranded,
            Self::Storage | Self::Invalid => MaturityRefusal::ServiceUnavailable,
        }
    }
}

enum Row {
    Valid(MaturityScope, MaturityRecord),
    /// Kept as written. `None`: its scope cannot be told, so it guards every scope.
    Malformed(Option<MaturityScope>, Value),
}

impl Row {
    fn is_of(&self, scope: &MaturityScope) -> bool {
        match self {
            Self::Valid(own, _) | Self::Malformed(Some(own), _) => own == scope,
            Self::Malformed(None, _) => false,
        }
    }
}

fn block(value: Option<&Value>) -> Option<Option<u64>> {
    match value {
        None => Some(None),
        Some(value) => value
            .as_u64()
            .filter(|block| *block <= MAX_SAFE_INTEGER)
            .map(Some),
    }
}

fn strict(value: Option<&Value>) -> Option<Felt> {
    value?.as_str().and_then(felt::parse)
}

fn non_zero(value: Option<&Value>) -> Option<Felt> {
    value?.as_str().and_then(felt::parse_non_zero)
}

/// `isWriteOnceSlots`: sorted (as strings), distinct, canonical non-zero felts, 1 to 64.
fn slots(value: &Value) -> Option<Vec<Felt>> {
    let items = value.as_array()?;
    if items.is_empty() || items.len() > MAX_RELAY_CLAIM_SLOTS {
        return None;
    }
    let texts: Vec<&str> = items.iter().map(Value::as_str).collect::<Option<_>>()?;
    if texts.windows(2).any(|pair| pair[0] >= pair[1]) {
        return None;
    }
    texts
        .iter()
        .map(|text| felt::parse_canonical_non_zero(text))
        .collect()
}

fn scope_of(row: &Map<String, Value>) -> Option<MaturityScope> {
    let network = NetworkId::from_catalog_id(row.get("networkId")?.as_str()?)?;
    let account_id = row.get("accountId")?.as_str()?;
    if !is_account_id_for_network(account_id, network) {
        return None;
    }
    let pool = non_zero(row.get("poolAddress"))?;
    Some(MaturityScope {
        account_id: account_id.to_string(),
        network,
        pool,
    })
}

/// `isSubmittingIdentity`.
fn submitting(row: &Map<String, Value>) -> Option<Claim> {
    let has = |key: &str| row.contains_key(key);
    if has("acceptedBlock") {
        return None;
    }
    if !has("transactionHash") && !has("senderAddress") && !has("nonce") {
        let route = match row.get("route") {
            None => None,
            Some(value) => Some(match value.as_str()? {
                "account" => Route::Account,
                "relay" => Route::Relay,
                _ => return None,
            }),
        };
        let write_once_slots = match row.get("writeOnceSlots") {
            None => None,
            Some(value) if route == Some(Route::Relay) => Some(slots(value)?),
            Some(_) => return None,
        };
        return Some(Claim::Unsigned {
            route,
            write_once_slots,
        });
    }
    if has("route") || has("writeOnceSlots") {
        return None;
    }
    Some(Claim::Signed(SignedSubmission {
        transaction_hash: non_zero(row.get("transactionHash"))?,
        sender: non_zero(row.get("senderAddress"))?,
        nonce: strict(row.get("nonce"))?,
    }))
}

/// `isStoredMaturity`, then `readScope`'s copy of the record.
fn record_of(row: &Map<String, Value>) -> Option<MaturityRecord> {
    if row.keys().any(|key| !KNOWN_KEYS.contains(&key.as_str())) {
        return None;
    }
    let absent = |keys: &[&str]| keys.iter().all(|key| !row.contains_key(*key));
    match row.get("state")?.as_str()? {
        "submitting" => submitting(row).map(MaturityRecord::Submitting),
        "released"
            if absent(&[
                "route",
                "senderAddress",
                "nonce",
                "transactionHash",
                "writeOnceSlots",
            ]) =>
        {
            Some(MaturityRecord::Released {
                accepted_block: block(row.get("acceptedBlock"))??,
            })
        }
        "submitted" if absent(&["route", "writeOnceSlots", "senderAddress", "nonce"]) => {
            Some(MaturityRecord::Submitted {
                transaction_hash: non_zero(row.get("transactionHash"))?,
                accepted_block: block(row.get("acceptedBlock"))?,
            })
        }
        _ => None,
    }
}

fn parse_row(value: Value) -> Row {
    let Some(row) = value.as_object() else {
        return Row::Malformed(None, value);
    };
    let scope = scope_of(row);
    match (scope, record_of(row)) {
        (Some(scope), Some(record)) => Row::Valid(scope, record),
        (scope, _) => Row::Malformed(scope, value),
    }
}

/// The stored row: the scope's fields beside the record's, canonical felts throughout.
fn encode(scope: &MaturityScope, record: &MaturityRecord) -> Value {
    let mut row = json!({
        "accountId": scope.account_id,
        "networkId": scope.network.catalog_id(),
        "poolAddress": felt::canonical(&scope.pool),
    });
    let fields = match record {
        MaturityRecord::Submitting(Claim::Signed(signed)) => json!({
            "state": "submitting",
            "transactionHash": felt::canonical(&signed.transaction_hash),
            "senderAddress": felt::canonical(&signed.sender),
            "nonce": felt::canonical(&signed.nonce),
        }),
        MaturityRecord::Submitting(Claim::Unsigned {
            route,
            write_once_slots,
        }) => {
            let mut fields = json!({ "state": "submitting" });
            if let Some(route) = route {
                let route = match route {
                    Route::Account => "account",
                    Route::Relay => "relay",
                };
                fields["route"] = json!(route);
            }
            if let Some(slots) = write_once_slots {
                let slots: Vec<String> = slots.iter().map(felt::canonical).collect();
                fields["writeOnceSlots"] = json!(slots);
            }
            fields
        }
        MaturityRecord::Submitted {
            transaction_hash,
            accepted_block,
        } => {
            let mut fields = json!({
                "state": "submitted",
                "transactionHash": felt::canonical(transaction_hash),
            });
            if let Some(block) = accepted_block {
                fields["acceptedBlock"] = json!(block);
            }
            fields
        }
        MaturityRecord::Released { accepted_block } => {
            json!({ "state": "released", "acceptedBlock": accepted_block })
        }
    };
    if let (Some(row), Value::Object(fields)) = (row.as_object_mut(), fields) {
        row.extend(fields);
    }
    row
}

/// A `submitted` row that has its block: the only kind eviction may drop (`isSettled`).
fn is_settled(row: &Row) -> bool {
    matches!(
        row,
        Row::Valid(
            _,
            MaturityRecord::Submitted {
                accepted_block: Some(_),
                ..
            }
        )
    )
}

/// The maturity store over a host's storage. See the module docs for the host contract.
pub struct MaturityStore<'a> {
    storage: &'a dyn Storage,
}

impl<'a> MaturityStore<'a> {
    pub fn new(storage: &'a dyn Storage) -> Self {
        Self { storage }
    }

    fn rows(&self) -> Result<Vec<Row>, StoreError> {
        let Some(bytes) = self
            .storage
            .read(MATURITY_FILE)
            .map_err(|_| StoreError::Storage)?
        else {
            return Ok(Vec::new());
        };
        if bytes.len() > MAX_FILE_BYTES {
            return Err(StoreError::Unreadable);
        }
        match serde_json::from_slice(&bytes) {
            Ok(Value::Array(rows)) => Ok(rows.into_iter().map(parse_row).collect()),
            _ => Err(StoreError::Unreadable),
        }
    }

    fn find(rows: &[Row], scope: &MaturityScope) -> Result<Option<MaturityRecord>, StoreError> {
        let mut found = None;
        for row in rows {
            match row {
                Row::Malformed(None, _) => return Err(StoreError::Unreadable),
                Row::Malformed(Some(own), _) if own == scope => return Err(StoreError::Unreadable),
                Row::Valid(own, record) if own == scope && found.is_none() => {
                    found = Some(record.clone());
                }
                _ => {}
            }
        }
        Ok(found)
    }

    /// `read`: the scope's record, `None` for a clean scope.
    pub fn read(&self, scope: &MaturityScope) -> Result<Option<MaturityRecord>, StoreError> {
        Self::find(&self.rows()?, scope)
    }

    /// Applies `next` to the scope when `decide` approves its current record (`writeScope`): the
    /// scope's row is moved to the end, and other scopes' settled rows past `MAX_RECORDS` are
    /// evicted, never the row written (#729). Returns whether it wrote.
    fn mutate(
        &self,
        scope: &MaturityScope,
        decide: impl FnOnce(Option<&MaturityRecord>) -> bool,
        next: Option<&MaturityRecord>,
    ) -> Result<bool, StoreError> {
        let rows = self.rows()?;
        if !decide(Self::find(&rows, scope)?.as_ref()) {
            return Ok(false);
        }
        let mut rows: Vec<Row> = rows.into_iter().filter(|row| !row.is_of(scope)).collect();
        if let Some(record) = next {
            let row = encode(scope, record);
            match parse_row(row.clone()) {
                Row::Valid(own, read) if own == *scope && read == *record => {}
                _ => return Err(StoreError::Invalid),
            }
            rows.push(Row::Valid(scope.clone(), record.clone()));
        }
        let protected = next.map(|_| rows.len() - 1);
        let mut excess = rows.len().saturating_sub(MAX_RECORDS);
        let mut index = 0;
        rows.retain(|row| {
            let keep = excess == 0 || !is_settled(row) || Some(index) == protected;
            excess -= usize::from(!keep);
            index += 1;
            keep
        });
        self.save(&rows)?;
        Ok(true)
    }

    fn save(&self, rows: &[Row]) -> Result<(), StoreError> {
        let values: Vec<Value> = rows
            .iter()
            .map(|row| match row {
                Row::Valid(scope, record) => encode(scope, record),
                Row::Malformed(_, raw) => raw.clone(),
            })
            .collect();
        let bytes = serde_json::to_vec(&values).map_err(|_| StoreError::Storage)?;
        self.storage
            .write(MATURITY_FILE, &bytes)
            .map_err(|_| StoreError::Storage)
    }

    /// `write`: sets (or, with `None`, clears) the scope's record.
    pub fn write(
        &self,
        scope: &MaturityScope,
        record: Option<&MaturityRecord>,
    ) -> Result<(), StoreError> {
        self.mutate(scope, |_| true, record).map(|_| ())
    }

    /// `replaceIfCurrentHash`: writes `record` only while the scope's record names `hash`.
    pub fn replace_if_current_hash(
        &self,
        scope: &MaturityScope,
        hash: &Felt,
        record: Option<&MaturityRecord>,
    ) -> Result<bool, StoreError> {
        let names = |current: Option<&MaturityRecord>| current.is_some_and(|r| r.names_hash(hash));
        self.mutate(scope, names, record)
    }

    /// `releaseUnsigned`: clears the scope only while it holds an unsigned `account` claim.
    pub fn release_unsigned(&self, scope: &MaturityScope) -> Result<bool, StoreError> {
        let unsigned = |current: Option<&MaturityRecord>| {
            current.is_some_and(MaturityRecord::is_unsigned_account_claim)
        };
        self.mutate(scope, unsigned, None)
    }

    /// `releaseRelayClaim`: replaces the relay claim that recorded exactly `slots` with a
    /// `released` floor at `block`.
    pub fn release_relay_claim(
        &self,
        scope: &MaturityScope,
        slots: &[Felt],
        block: u64,
    ) -> Result<bool, StoreError> {
        let matches = |current: Option<&MaturityRecord>| {
            current.is_some_and(|record| record.is_relay_claim_with(slots))
        };
        let floor = MaturityRecord::Released {
            accepted_block: block,
        };
        self.mutate(scope, matches, Some(&floor))
    }

    /// `releaseSubmitting`: clears the scope only while it still holds the `submitting` record
    /// `expected`.
    pub fn release_submitting(
        &self,
        scope: &MaturityScope,
        expected: &MaturityRecord,
    ) -> Result<bool, StoreError> {
        if !matches!(expected, MaturityRecord::Submitting(_)) {
            return Ok(false);
        }
        self.mutate(scope, |current| current == Some(expected), None)
    }

    /// "Unlock anyway" over an unreadable scope: drops the scope's rows, or, when the file or a
    /// row of unknown scope is what cannot be read, sets the whole file aside.
    fn set_aside(&self, scope: &MaturityScope) -> Result<(), StoreError> {
        match self.rows() {
            Ok(rows)
                if !rows
                    .iter()
                    .any(|row| matches!(row, Row::Malformed(None, _))) =>
            {
                let rows: Vec<Row> = rows.into_iter().filter(|row| !row.is_of(scope)).collect();
                self.save(&rows)
            }
            Ok(_) | Err(StoreError::Unreadable) => self
                .storage
                .rename(MATURITY_FILE, UNREADABLE_FILE)
                .map_err(|_| StoreError::Storage),
            Err(error) => Err(error),
        }
    }
}

/// `releasePendingWrite`, the person's "Unlock anyway": clears the scope's `submitting` record,
/// read now, and returns whether one was cleared. The earlier write may still land; call it only
/// from an explicit, informed action. Refused (`Unresolved`) while a send holds the scope, so the
/// marker a running send may still be signing is never cleared. A scope the store cannot read
/// (see the module docs) is unlocked the same way: its rows are dropped, or the unreadable file is
/// set aside under `UNREADABLE_FILE`, which reopens every scope it guarded.
pub fn release_pending_write(
    storage: &dyn Storage,
    live: &Arc<LiveSends>,
    scope: &MaturityScope,
) -> Result<bool, MaturityRefusal> {
    let Some(_claim) = live.claim(scope) else {
        return Err(MaturityRefusal::Unresolved);
    };
    let store = MaturityStore::new(storage);
    let cleared = match store.read(scope) {
        Ok(Some(seen @ MaturityRecord::Submitting(_))) => store.release_submitting(scope, &seen),
        Ok(_) => Ok(false),
        Err(StoreError::Unreadable) => store.set_aside(scope).map(|()| true),
        Err(error) => Err(error),
    };
    cleared.map_err(StoreError::refusal)
}

#[cfg(test)]
#[path = "maturity_store_tests.rs"]
pub(crate) mod tests;
