//! The poisoning gate a dapp's private invoke takes at request time (the card's flag) and again
//! before its proof.

use wallet_core::catalog::TokenInfo;
use wallet_core::privacy::proof::{InvokeArg, ReviewedAction};
use wallet_core::send::call_decode::Known;
use wallet_core::send::calls::{transfer_flags, ReviewFlag};
use wallet_core::send::multisig_review::refuse_poisoned;
use wallet_core::Felt;

/// `refusePoisonedStrk20Actions`: whether any address the batch pays or authorizes mimics
/// `sender` or an address in `trusted`. A shadow invoke's calls take the public routes' refusal
/// (`refuse_poisoned`: payee, then a grant's spender or operator, a revoke exempt on one of
/// `tokens`); every other action is probed as a `transfer` payee: its stated recipient (a deposit
/// only when it names one), or for a flat invoke, which has no entrypoint, each concrete calldata
/// felt, as the extension does. A placeholder is not probed: `PoolAddress` resolves to the
/// wallet's pinned pool and `OpenNoteId` to an id the pool assigns, so a site chooses neither.
pub(crate) fn poisoned(
    actions: &[ReviewedAction],
    sender: &Felt,
    trusted: &[Felt],
    tokens: &[TokenInfo],
) -> bool {
    let payee = |recipient: &Felt| {
        transfer_flags(recipient, sender, trusted, &[]).contains(&ReviewFlag::AddressPoisoning)
    };
    actions.iter().any(|action| match action {
        ReviewedAction::Transfer { recipient, .. }
        | ReviewedAction::OpenTransfer { recipient, .. }
        | ReviewedAction::Withdraw { recipient, .. } => payee(recipient),
        ReviewedAction::Deposit { recipient, .. } => recipient.as_ref().is_some_and(payee),
        ReviewedAction::ShadowInvoke { calls, .. } => {
            let known = Known {
                tokens,
                nft_contracts: &[],
            };
            refuse_poisoned(sender, calls, &known, &[], trusted).is_err()
        }
        ReviewedAction::Invoke { calldata, .. } => calldata
            .iter()
            .any(|arg| matches!(arg, InvokeArg::Felt(value) if payee(value))),
        ReviewedAction::Register => false,
    })
}

#[cfg(test)]
#[path = "private_invoke_policy_tests.rs"]
mod tests;
