//! A site's batch as the gasless path takes it (`Plan::gasless_basis` for `Kind::Invoke`), after
//! the extension's `estimateInvokeApprovalFee` and `gaslessStrkAffordability`: offered only for a
//! site's batch on a deployed account whose STRK cannot cover the fee plus the STRK the calls
//! spend, its calls exactly the reviewed ones, and taken once, closing the STRK path.

use crate::plan_support;

use plan_support::node::*;
use plan_support::*;
use starknet_wallet_core::catalog::TokenInfo;
use starknet_wallet_core::send::call_decode::Known;
use starknet_wallet_core::send::calls::Call;
use starknet_wallet_core::send::plan::{Invoke, Kind, PendingKind, Plan};
use starknet_wallet_core::send::plan_gasless::GaslessBasis;
use starknet_wallet_core::send::review_flags::ReviewContext;
use starknet_wallet_core::send::types::{FeeAffordability, SendError, SendStep, StepReply};
use starknet_wallet_core::send::u256::U256;
use starknet_wallet_core::Felt;

const SITE: &str = "https://app.example";
/// 1.5 STRK in base units.
const AMOUNT: u128 = 1_500_000_000_000_000_000;

fn call(contract: &str, entrypoint: &str, calldata: Vec<Felt>) -> Call {
    Call {
        contract_address: f(contract),
        entrypoint: entrypoint.into(),
        calldata,
    }
}

fn eth_transfer() -> Call {
    call(
        ETH,
        "transfer",
        vec![f(ACCOUNT_1), Felt::from(7u8), Felt::ZERO],
    )
}

fn strk_transfer() -> Call {
    call(
        STRK,
        "transfer",
        vec![f(ACCOUNT_1), Felt::from(AMOUNT), Felt::ZERO],
    )
}

/// `calls` reviewed for the account, from `SITE` when `site`, with `balance` STRK, up to review
/// on a node that finds the account `deployed`.
fn reviewed(calls: Vec<Call>, site: bool, balance: u128, deployed: bool) -> (Host, Plan) {
    let host = Host::new();
    let account = oz_account(&host);
    let tokens = [TokenInfo {
        address: STRK.into(),
        decimals: 18,
        name: "Starknet Token".into(),
        symbol: "STRK".into(),
    }];
    let context = ReviewContext {
        known: Known {
            tokens: &tokens,
            nft_contracts: &[],
        },
        ..ReviewContext::default()
    };
    let mut batch = Invoke::reviewed(&account, calls, &bramble_core::SEND_POLICY, &context)
        .unwrap()
        .with_fee_balance(U256::from_u128(balance));
    if site {
        batch = batch.with_dapp_origin(SITE);
    }
    let mut plan = Plan::new(
        account,
        Kind::Invoke(Box::new(batch)),
        bramble_core::SEND_POLICY,
    );
    let mut node = Node::sepolia(deployed);
    let first = plan.advance(&host, StepReply::Start).unwrap();
    assert_eq!(
        run_until(&mut plan, &host, &mut node, first, never),
        SendStep::Review
    );
    (host, plan)
}

fn basis(plan: &Plan) -> Option<GaslessBasis> {
    plan.gasless_basis(&f(STRK))
}

#[test]
fn a_sites_short_batch_offers_its_reviewed_calls_exactly() {
    let calls = vec![eth_transfer(), strk_transfer()];
    let (host, mut plan) = reviewed(calls.clone(), true, 0, true);
    let basis = basis(&plan).expect("short of STRK");
    assert_eq!(basis.calls, calls);
    assert_eq!(basis.calls, plan.invoke().unwrap().signed_calls());
    assert!(basis.deployed && basis.strk_fee != U256::ZERO);
    assert_eq!(basis.origin.as_deref(), Some(SITE));
    assert_eq!(basis.summary, "https://app.example submitted 2 calls");
    assert!(matches!(basis.row, PendingKind::Invoke { .. }));

    // Taken once: the STRK path is closed, and nothing is offered again.
    assert_eq!(plan.take_for_gasless(&f(STRK)), Some(basis));
    assert!(plan.take_for_gasless(&f(STRK)).is_none());
    assert_eq!(
        plan.advance(&host, StepReply::Confirm),
        Err(SendError::PlanClosed)
    );
}

#[test]
fn the_strk_the_calls_spend_counts_toward_the_shortfall() {
    // `gaslessStrkAffordability`: the card's verdict is fee-only, the offer's adds the spend.
    let (_host, plan) = reviewed(vec![strk_transfer()], true, AMOUNT, true);
    assert_eq!(
        plan.current_review().unwrap().affordability,
        FeeAffordability::Sufficient
    );
    assert!(basis(&plan).is_some());
    let (_host, plan) = reviewed(vec![strk_transfer()], true, 10 * AMOUNT, true);
    assert!(basis(&plan).is_none(), "STRK covers the fee and the spend");
}

#[test]
fn an_unknown_strk_call_hides_the_offer() {
    let mint = call(STRK, "mint", vec![f(ACCOUNT_1)]);
    let (_host, plan) = reviewed(vec![mint], true, 0, true);
    assert!(basis(&plan).is_none());
}

#[test]
fn only_a_sites_batch_on_a_deployed_account_qualifies() {
    let (_host, plan) = reviewed(vec![eth_transfer()], false, 0, true);
    assert!(basis(&plan).is_none(), "the wallet's own batch");
    // The relay cannot deploy an account.
    let (_host, plan) = reviewed(vec![eth_transfer()], true, 0, false);
    assert!(plan.current_review().unwrap().requires_deployment);
    assert!(basis(&plan).is_none());
}
