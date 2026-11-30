//! Explicit user override for a stranded STRK20 write.

use std::sync::Arc;

use super::super::maturity::LiveSends;
use super::{
    MaturityRecord, MaturityRefusal, MaturityScope, MaturityStore, Row, Storage, StoreError,
    MATURITY_FILE, UNREADABLE_FILE,
};

impl MaturityStore<'_> {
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
