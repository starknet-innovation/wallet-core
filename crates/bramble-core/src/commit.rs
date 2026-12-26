//! The one way a session's payload changes and is saved: `WalletCore::commit`. The session always
//! ends up holding what the disk holds. A write that never landed is rolled back in memory; one
//! that replaced its file and then failed (`files::write_atomic`: the directory could not be
//! synced) is kept, because a restart would show it. Both are reported as errors, and both are
//! safe to retry.

use crate::account_store::{self, PayloadSnapshot, VaultPayload};
use crate::container::{Dek, StoredVault};
use crate::files::storage;
use crate::vault::Envelope;
use crate::wallet::{Session, WalletCore};
use crate::{public_store, vault_v13, CoreError};

/// A save that failed, and whether the new file is on disk all the same.
pub(crate) struct Unsaved {
    pub error: CoreError,
    pub landed: bool,
}

impl From<CoreError> for Unsaved {
    /// A failure before anything was written.
    fn from(error: CoreError) -> Self {
        Self {
            error,
            landed: false,
        }
    }
}

impl WalletCore {
    /// Applies `change` to the payload and saves it. On an error the session is restored, unless
    /// the new file is on disk anyway: then the session keeps it, so a restart changes nothing.
    pub(crate) fn commit<T>(
        &self,
        session: &mut Session,
        change: impl FnOnce(&mut VaultPayload) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        let before = session.payload.snapshot();
        let saved = change(&mut session.payload)
            .map_err(Unsaved::from)
            .and_then(|value| self.persist_payload(session, &before).map(|()| value));
        saved.map_err(|unsaved| {
            if !unsaved.landed {
                session.payload.restore(before);
            }
            unsaved.error
        })
    }

    /// Writes what moved since `before`: the preferences file, and the vault, re-sealed under
    /// its DEK (no KDF) with the file's slots kept. Every mutation today moves one or the other,
    /// so each write is one atomic file. Were both to move, the preferences go first, and the
    /// vault only once they are on disk: a vault failure after them leaves names for accounts the
    /// vault lacks, which loading drops. Checks every structural invariant first, so a write can
    /// never store a payload `open` would refuse.
    fn persist_payload(
        &self,
        session: &mut Session,
        before: &PayloadSnapshot,
    ) -> Result<(), Unsaved> {
        let payload = &session.payload;
        account_store::check_consistent(payload)?;
        let mut preferences = Ok(());
        if payload.preferences_changed(before) {
            preferences =
                public_store::save_preferences(&self.data_dir, payload).map_err(|error| Unsaved {
                    error,
                    landed: public_store::holds_preferences(&self.data_dir, payload),
                });
            if matches!(&preferences, Err(unsaved) if !unsaved.landed) {
                return preferences;
            }
        }
        if payload.vault_changed(before) {
            self.reseal(&session.dek, &session.password_slot, payload)?;
        }
        preferences
    }

    /// Re-seals `payload` at its schema under `dek` (no KDF) into the file on disk, one atomic
    /// write with the file's slots kept; refuses a file whose passphrase slot is not `slot`.
    pub(crate) fn reseal(
        &self,
        dek: &Dek,
        slot: &Envelope,
        payload: &VaultPayload,
    ) -> Result<(), Unsaved> {
        let json = vault_v13::encode(payload)?;
        let _file = self.lock_file();
        let base = match self.read_vault()? {
            StoredVault::Container(file) if file.password_slot == *slot => *file,
            _ => return Err(storage("vault changed on disk").into()),
        };
        let next = base
            .with_payload(dek, payload.schema_version, &json)
            .map_err(CoreError::from)?;
        self.write_vault(&next).map_err(|error| Unsaved {
            error,
            // Every seal draws a fresh nonce, so an equal file can only be this write.
            landed: matches!(self.read_vault(), Ok(StoredVault::Container(file)) if *file == next),
        })
    }
}
