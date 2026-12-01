//! Match the relay output's invoke to the exact signed client action.

use super::invocation::ProofInvocation;
use super::pool_actions::{decode_compile_actions, PoolAction};
use super::proof::CallAndProof;
use super::shadow_reads::scope_commitment;
use crate::send::proof_relay_slots::{matches_invoke, ProvedInvoke};

pub(super) fn matches(invocation: &ProofInvocation, proof: &CallAndProof) -> bool {
    let Some(calldata) = invocation.calldata().get(4..) else {
        return false;
    };
    let [account, key, ..] = calldata else {
        return false;
    };
    let account = account.expose_secret();
    let Some(actions) = decode_compile_actions(calldata, account, key) else {
        return false;
    };
    let mut invokes = actions.into_iter().filter_map(|action| match action {
        PoolAction::Invoke { contract, calldata } => Some((false, contract, calldata)),
        PoolAction::ComputeAndInvoke {
            contract,
            compute,
            mut invoke,
        } => {
            let [name, nonce] = compute.as_slice() else {
                return None;
            };
            let commitment = scope_commitment(account, key, &contract, name, Some(nonce));
            invoke.insert(0, commitment);
            Some((true, contract, invoke))
        }
        _ => None,
    });
    let Some((computed, contract, calldata)) = invokes.next() else {
        return false;
    };
    invokes.next().is_none()
        && matches_invoke(
            &proof.call.calldata,
            &ProvedInvoke {
                computed,
                contract,
                calldata: &calldata,
            },
        )
}
