//! The poisoning gate a dapp's private invoke takes at request time (the card's flag) and again
//! before its proof.

use wallet_core::catalog::TokenInfo;
use wallet_core::privacy::proof::{InvokeArg, ReviewedAction};
use wallet_core::send::call_decode::Known;
use wallet_core::send::calls::{transfer_flags, Call, ReviewFlag};
use wallet_core::send::multisig_review::refuse_poisoned;
use wallet_core::Felt;

/// `refusePoisonedStrk20Actions`: whether any address the batch pays or authorizes mimics
/// `sender` or an address in `trusted`. A shadow invoke's calls take the public routes' refusal
/// (`refuse_poisoned`: payee, then a grant's spender or operator, a revoke exempt on one of
/// `tokens`); a flat invoke has no entrypoint, so each concrete calldata felt is probed as a
/// `transfer` payee, as the extension does. A placeholder is not probed: `PoolAddress` resolves to
/// the wallet's pinned pool and `OpenNoteId` to an id the pool assigns, so a site chooses neither.
pub(crate) fn poisoned(
    actions: &[ReviewedAction],
    sender: &Felt,
    trusted: &[Felt],
    tokens: &[TokenInfo],
) -> bool {
    let known = Known {
        tokens,
        nft_contracts: &[],
    };
    let refused = |calls: &[Call]| refuse_poisoned(sender, calls, &known, &[], trusted).is_err();
    actions.iter().any(|action| match action {
        ReviewedAction::Transfer { recipient, .. }
        | ReviewedAction::OpenTransfer { recipient, .. }
        | ReviewedAction::Withdraw { recipient, .. } => {
            transfer_flags(recipient, sender, trusted, &[]).contains(&ReviewFlag::AddressPoisoning)
        }
        ReviewedAction::ShadowInvoke { calls, .. } => refused(calls),
        ReviewedAction::Invoke { contract, calldata } => {
            let probes: Vec<Call> = calldata
                .iter()
                .filter_map(|arg| match arg {
                    InvokeArg::Felt(value) => Some(Call {
                        contract_address: *contract,
                        entrypoint: "transfer".into(),
                        calldata: vec![*value, Felt::ZERO, Felt::ZERO],
                    }),
                    InvokeArg::PoolAddress | InvokeArg::OpenNoteId(_) => None,
                })
                .collect();
            refused(&probes)
        }
        ReviewedAction::Register | ReviewedAction::Deposit { .. } => false,
    })
}

#[cfg(test)]
#[path = "private_invoke_policy_tests.rs"]
mod tests;
