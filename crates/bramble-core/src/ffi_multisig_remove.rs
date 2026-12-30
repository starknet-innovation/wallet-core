//! Removing a saved shared account (`removeMultisig` in `multisig-account-ops.ts`): refused while
//! anything of it is under way, and held for the person's confirmation while this wallet holds its
//! STRK20 viewing key, or the record is the only copy of an undeployed account's deployment or
//! holds terminal history.

use wallet_core::send::multisig_intent::IntentState;

use crate::multisig_guard::{self, OperationClaim};
use crate::multisig_tx_ops::refused;
use crate::{coordination, multisig_intents, CoreError, WalletCore};

/// The extension's refusal while an intent is open, a submission is claimed or a relay is live.
pub(crate) const REMOVAL_BLOCKED: &str = "Argent multisig has a pending or unresolved operation";
/// The extension's `UNDEPLOYED_REMOVAL_UNCONFIRMED`.
pub(crate) const UNDEPLOYED_UNCONFIRMED: &str = "confirm removal of an undeployed Argent multisig";
pub(crate) const HISTORY_UNCONFIRMED: &str = "confirm removal of terminal Argent multisig history";
// The viewing key comes from a throwaway phrase and can never be derived again. One confirmation
// removes everything, so each of these also names what else goes.
pub(crate) const KEY_UNCONFIRMED: &str =
    "confirm removal of an Argent multisig and its STRK20 viewing key";
pub(crate) const KEY_AND_HISTORY_UNCONFIRMED: &str =
    "confirm removal of an Argent multisig, its STRK20 viewing key and terminal history";
pub(crate) const KEY_AND_UNDEPLOYED_UNCONFIRMED: &str =
    "confirm removal of an undeployed Argent multisig and its STRK20 viewing key";

fn unconfirmed(reason: &str) -> CoreError {
    CoreError::MultisigRemovalUnconfirmed {
        reason: reason.into(),
    }
}

#[uniffi::export]
impl WalletCore {
    /// `wallet.removeMultisig`: removes a shared account, its observed authority, signing
    /// intents, checkpoint and held packages, STRK20 keys and rounds, and its site grants and
    /// selection (`dapp_multisig::forget`).
    ///
    /// Refused (`InvalidInput`, `REMOVAL_BLOCKED`) while an intent of it is collecting, ready or
    /// submitted (submitted intents settle from their activity rows first, as `multisig_intents`
    /// does), while a submission of one of its intents is under way in this process, or while
    /// this wallet holds a proved send or unshield the relay has not accepted. Then, unless
    /// `confirm_history_removal`, refused with `MultisigRemovalUnconfirmed`: when the
    /// record carries a deployment commitment the chain has not been seen to match (no refresh
    /// stored its `currentConfig`, which counts as undeployed, as the extension's failed read
    /// does), else when any intent of it is stored; and whenever this wallet holds a viewing key
    /// for it, under any pool, with a reason that names the key and whichever of those applies.
    /// No network is read here.
    pub fn remove_multisig(
        &self,
        id: String,
        confirm_history_removal: bool,
    ) -> Result<(), CoreError> {
        self.require_unlocked()?;
        let dir = self.data_dir();
        let record = self.multisig_record(&id)?;
        multisig_guard::settle(dir, &id)?;
        let intents: Vec<_> = multisig_intents::load(dir)?
            .into_iter()
            .filter(|intent| intent.account_id == id)
            .collect();
        // Held to the end, so no submission of these intents starts while they are removed. A
        // signing claim never blocks: one on an open intent is refused below, and one on a
        // terminal intent is the extension's exception.
        let claims: Option<Vec<_>> = intents
            .iter()
            .map(|intent| OperationClaim::submit(dir, &intent.id))
            .collect();
        let open = intents.iter().any(|intent| {
            matches!(
                intent.state,
                IntentState::Collecting | IntentState::Ready | IntentState::Submitted
            )
        });
        // Held through the removal, which deletes the CallSet rounds under it.
        let _file = crate::privacy::maturity::lock_file();
        if claims.is_none() || open || crate::privacy::callsets::has_live_relay(dir, &id)? {
            return Err(refused(REMOVAL_BLOCKED));
        }
        if !confirm_history_removal {
            let undeployed = record.deployment.is_some() && record.current_config.is_none();
            let reason = match (
                self.holds_multisig_key(&id)?,
                undeployed,
                intents.is_empty(),
            ) {
                (true, true, _) => Some(KEY_AND_UNDEPLOYED_UNCONFIRMED),
                (true, false, false) => Some(KEY_AND_HISTORY_UNCONFIRMED),
                (true, false, true) => Some(KEY_UNCONFIRMED),
                (false, true, _) => Some(UNDEPLOYED_UNCONFIRMED),
                (false, false, false) => Some(HISTORY_UNCONFIRMED),
                (false, false, true) => None,
            };
            if let Some(reason) = reason {
                return Err(unconfirmed(reason));
            }
        }
        // The intents first, and only those judged above: one stored since (a proposal, an
        // import or a sync) refuses the removal rather than being deleted unseen. A failure
        // after them leaves the record, which removal can retry, never intents with no account
        // to show or remove them by.
        let checked: Vec<String> = intents.iter().map(|intent| intent.id.clone()).collect();
        // Acquire the session before the intent writer lock, as a session-bound
        // writer can itself need the intent store. Hold both through removal.
        self.with_session(false, |session| {
            let removed =
                multisig_intents::remove_account_if_unchanged(dir, &id, &checked, || {
                    // A later re-add must not reconnect the account to any site.
                    crate::dapp_multisig::forget(dir, session, &id)?;
                    self.remove_multisig_and_keys(session, &id)
                })?;
            if !removed {
                return Err(refused(REMOVAL_BLOCKED));
            }
            Ok(())
        })?;
        coordination::update(dir, |file| {
            file.checkpoints
                .retain(|checkpoint| checkpoint.account_id != id);
            file.held.retain(|held| held.account_id != id);
        })
    }
}

#[cfg(test)]
#[path = "ffi_multisig_remove_tests.rs"]
mod tests;
