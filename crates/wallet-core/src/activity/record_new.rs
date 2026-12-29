//! The two reads across every scope a sponsored deployment needs (audit A17): `recordIfAbsent`,
//! which writes a row only when no row of any account already carries its hash, and whether any
//! row with a hash shows it failed (`sponsoredAttemptState`'s `attemptFailed`). Each is one load
//! of the log, so it is one step under the log's lock.

use super::store::{valid, ActivityLog, Entry};
use crate::felt;
use crate::send::judge::TxStatus;
use crate::Felt;

impl ActivityLog<'_> {
    /// Whether the last read found a file it could neither read nor set aside: it read as empty,
    /// which says nothing about the rows stored (the extension's failed `list`).
    pub fn unread(&self) -> bool {
        self.stuck
    }

    /// `recordIfAbsent`: records `entry` (status `pending`) only when no row of any scope carries
    /// its hash, so a relay's hash this wallet already holds never replaces that row or sheds its
    /// fee. `Some(true)` when written; `Some(false)` when a row already holds the hash (left
    /// untouched) or the entry is not one the log keeps; `None` when the log cannot be read or
    /// written, which the caller treats as "cannot say".
    pub fn record_if_absent(&mut self, entry: Entry) -> Option<bool> {
        let log = self.load_log();
        if self.stuck {
            return None;
        }
        let hash = felt::parse(&entry.hash);
        if hash.is_none() || !valid(&entry, &entry.account_id) {
            return Some(false);
        }
        let held = log
            .scopes
            .values()
            .flatten()
            .any(|row| felt::parse(&row.hash) == hash);
        if held {
            return Some(false);
        }
        // Absent from every scope and valid, so `record` fails only on the write.
        self.record(entry).then_some(true)
    }

    /// Whether any row, of any account, carries `hash` with a `rejected` or `reverted` status.
    pub fn failed_anywhere(&mut self, hash: &Felt) -> bool {
        self.load_log().scopes.values().flatten().any(|row| {
            felt::parse(&row.hash).as_ref() == Some(hash)
                && matches!(
                    super::store::parse_status(&row.status),
                    Some(TxStatus::Rejected | TxStatus::Reverted)
                )
        })
    }
}

#[cfg(test)]
#[path = "record_new_tests.rs"]
mod tests;
