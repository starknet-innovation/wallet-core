//! Renaming a shared account (`wallet.renameMultisig`, audit A7).

use crate::ffi_nostr_multisig::MultisigRecord;
use crate::multisig_store;
use crate::multisig_tx_ops::{refused, NOT_FOUND};
use crate::{CoreError, WalletCore};

#[uniffi::export]
impl WalletCore {
    /// `wallet.renameMultisig`: sets or clears (`None`) the name and changes nothing else. A
    /// name must pass `isMultisigName` (non-empty, JavaScript-trimmed, at most `name_length`
    /// UTF-16 units); the apps trim and send `None` for an empty field, as the extension's form
    /// does. Unlike the extension, the record need not be on an active network: the core has
    /// none, and the id names its network.
    pub fn rename_multisig(
        &self,
        multisig_id: String,
        name: Option<String>,
    ) -> Result<MultisigRecord, CoreError> {
        if !name.as_deref().is_none_or(multisig_store::is_name) {
            return Err(refused("invalid Argent multisig rename request"));
        }
        // Written under the session, so a lock cannot land mid-write (the extension rolls a
        // rename back when authorization lapses during it).
        let found = self.with_session(false, |_| {
            multisig_store::rename(self.data_dir(), &multisig_id, name)
        })?;
        if !found {
            return Err(refused(NOT_FOUND));
        }
        self.view_by_id(&multisig_id)
    }
}
