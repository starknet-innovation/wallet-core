//! Hand off wallet-owned proof results to the regular reviewed send plan.

use std::sync::Arc;

use wallet_core::privacy::prepare::Prepared;
use wallet_core::send::call_decode::Known;
use wallet_core::send::calls::erc20_approve;
use wallet_core::send::invoke::Invoke;
use wallet_core::send::plan::{Kind, Plan};
use wallet_core::send::proof_invoke::ProofSubmission;
use wallet_core::send::review_flags::ReviewContext;
use wallet_core::send::u256::U256;
use wallet_core::Felt;

use super::proof_steps::Strk20ProofError;
use crate::send::plan::{TransferPlan, SEND_POLICY};
use crate::send::wallet_ext::PlanAccount;
use crate::strk20::STRK20_MATURITY;
use crate::wallet::WalletCore;
use crate::{felt, networks};

pub(super) fn registration_plan(
    core: &Arc<WalletCore>,
    prepared: Prepared,
    pool_fee: u128,
    acting: &PlanAccount,
    pool: Felt,
) -> Result<Arc<TransferPlan>, Strk20ProofError> {
    let claim = prepared.claim.ok_or(Strk20ProofError::Refused)?;
    let mut calls = Vec::new();
    if pool_fee > 0 {
        let strk = wallet_core::portfolio::registry::strk_address(networks::all())
            .and_then(felt::parse_non_zero)
            .ok_or(Strk20ProofError::Refused)?;
        calls.push(erc20_approve(strk, pool, U256::from_u128(pool_fee)));
    }
    calls.push(prepared.proof.call);
    let context = ReviewContext {
        known: Known {
            tokens: &networks::info(acting.network).tokens,
            nft_contracts: &[],
        },
        known_contracts: &[pool],
        ..ReviewContext::default()
    };
    let invoke = Invoke::reviewed(&acting.account, calls, &SEND_POLICY, &context)
        .map_err(|_| Strk20ProofError::Refused)?
        .with_proof(
            &pool,
            ProofSubmission {
                proof: prepared.proof.proof,
                maturity: STRK20_MATURITY,
            },
        )
        .map_err(|_| Strk20ProofError::Refused)?
        .with_activity_summary("Activated private balances");
    let plan = Plan::new(
        acting.account.clone(),
        Kind::Invoke(Box::new(invoke)),
        SEND_POLICY,
    )
    .with_scope_claim(claim);
    Ok(TransferPlan::with_plan(
        core,
        acting.clone(),
        plan,
        Default::default(),
    ))
}
