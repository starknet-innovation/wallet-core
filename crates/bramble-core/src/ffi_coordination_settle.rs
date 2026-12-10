//! Whether a synced package settles: an intent that brings something new, and the import
//! refusals a later sync would only repeat.

use wallet_core::send::multisig_import::ImportError;
use wallet_core::send::multisig_intent::{IntentState, SigningIntent};
use wallet_core::send::multisig_review::CallReviewError;

use crate::multisig_tx_import::ImportRefusal;
use crate::CoreError;

/// `sharedIntentHasUpdate`: the package is new here, or adds a signer to a collecting or ready
/// intent.
pub(super) fn has_update(current: Option<&SigningIntent>, incoming: &SigningIntent) -> bool {
    let Some(current) = current else {
        return true;
    };
    matches!(current.state, IntentState::Collecting | IntentState::Ready)
        && incoming.signatures.iter().any(|signature| {
            !current
                .signatures
                .iter()
                .any(|stored| stored.public_key == signature.public_key)
        })
}

/// `FINAL_IMPORT_REFUSALS`, plus the call-safety refusals the extension throws
/// (`requireSafeArgentMultisigCalls`, the signer-change review), which it settles as final too.
/// Anything else (a read that did not finish, a call this wallet may accept once it trusts more,
/// a full store, storage) is opened again by a later sync.
pub(super) fn is_final(refusal: &ImportRefusal) -> bool {
    match refusal {
        ImportRefusal::Import(
            ImportError::AuthorityUnavailable
            | ImportError::UnsupportedClass
            | ImportError::ReadForAnotherAccount
            | ImportError::Review(
                CallReviewError::MissingCurrentConfig
                | CallReviewError::PoisonedRecipient
                | CallReviewError::PoisonedSpender,
            ),
        ) => false,
        ImportRefusal::Import(_) => true,
        ImportRefusal::Wallet(CoreError::InvalidInput { reason }) => [
            "Argent multisig intent invalid",
            "Argent multisig intent conflict",
        ]
        .contains(&reason.as_str()),
        ImportRefusal::Wallet(_) => false,
    }
}
