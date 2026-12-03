//! Hand off wallet-owned proof results to the regular reviewed send plan.

use std::sync::Arc;

use wallet_core::privacy::config::Route;
use wallet_core::privacy::prepare::Prepared;
use wallet_core::send::call_decode::Known;
use wallet_core::send::calls::erc20_approve;
use wallet_core::send::fees::Headroom;
use wallet_core::send::invoke::Invoke;
use wallet_core::send::plan::{Kind, Plan};
use wallet_core::send::proof_invoke::ProofSubmission;
use wallet_core::send::review_flags::ReviewContext;
use wallet_core::send::u256::U256;
use wallet_core::Felt;

use super::activity::{self, Operation};
use super::proof_steps::Strk20ProofError;
use super::shield::{CheckedShield, Shield};
use super::shield_plan::Strk20ShieldPlan;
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
    let mut calls = Vec::new();
    if pool_fee > 0 {
        let strk = wallet_core::portfolio::registry::strk_address(networks::all())
            .and_then(felt::parse_non_zero)
            .ok_or(Strk20ProofError::Refused)?;
        calls.push(erc20_approve(strk, pool, U256::from_u128(pool_fee)));
    }
    reviewed_plan(
        core,
        prepared,
        acting,
        pool,
        calls,
        |invoke| invoke.with_activity_summary(activity::REGISTRATION),
        None,
    )
}

pub(super) fn shield_plan(
    core: &Arc<WalletCore>,
    prepared: Prepared,
    acting: &PlanAccount,
    route: &Route,
    shield: Arc<Shield>,
    checked: CheckedShield,
) -> Result<Arc<Strk20ShieldPlan>, Strk20ProofError> {
    let strk_spend = shield.strk_spend(checked.fee)?;
    let mut calls = Vec::new();
    if strk_spend != U256::ZERO {
        calls.push(erc20_approve(shield.strk, route.pool, strk_spend));
    }
    if shield.token_address != shield.strk {
        calls.push(erc20_approve(shield.token_address, route.pool, shield.raw));
    }
    let row = activity::row(
        Operation::Shield {
            activates: checked.activate,
        },
        &shield.entered,
        &shield.token,
        shield.token_address,
        shield.recipient,
        acting.account.address,
    );
    let plan = reviewed_plan(
        core,
        prepared,
        acting,
        route.pool,
        calls,
        |invoke| row.apply(invoke),
        Some(checked.remaining_strk),
    )?;
    Ok(Strk20ShieldPlan::new(
        core, acting, route, shield, checked, plan,
    ))
}

fn reviewed_plan(
    core: &Arc<WalletCore>,
    prepared: Prepared,
    acting: &PlanAccount,
    pool: Felt,
    mut calls: Vec<wallet_core::send::calls::Call>,
    activity: impl FnOnce(Invoke) -> Invoke,
    fee_balance: Option<U256>,
) -> Result<Arc<TransferPlan>, Strk20ProofError> {
    let claim = prepared.claim.ok_or(Strk20ProofError::Refused)?;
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
        .map_err(|_| Strk20ProofError::Refused)
        .map(activity)?;
    let (invoke, policy) = match fee_balance {
        // The confirmation balance check reserves the reviewed fee. A higher submit
        // estimate must be reviewed again before we can spend that reserve.
        Some(balance) => (
            invoke.with_fee_balance(balance),
            wallet_core::send::plan::Policy {
                reviewed_fee_headroom: Headroom {
                    numerator: 1,
                    denominator: 1,
                },
                ..SEND_POLICY
            },
        ),
        None => (invoke, SEND_POLICY),
    };
    let plan = Plan::new(
        acting.account.clone(),
        Kind::Invoke(Box::new(invoke)),
        policy,
    )
    .with_scope_claim(claim);
    Ok(TransferPlan::with_plan(
        core,
        acting.clone(),
        plan,
        Default::default(),
    ))
}
