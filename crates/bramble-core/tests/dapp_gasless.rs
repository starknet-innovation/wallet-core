//! A site's invoke whose network fee is paid in USDC, after the extension's
//! `invoke-fee-review.ts` (offers) and `gasless-approval.ts` / `held-invoke-submit.ts` (the
//! choice, with no fallback to STRK): the approved card's plan offers the choice only when its
//! STRK falls short on Mainnet, the gateway's build must carry the reviewed calls exactly, and
//! the page is answered with the relay's hash, or UNKNOWN_ERROR when the choice is refused.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::gasless_export_support;

use std::sync::Arc;

use bramble_core::{
    ActivityKind, DappInvokeStart, DappReply, DappSession, DappSettled, GaslessFeeError,
    GaslessSubmitStep, HttpOutcome, NetworkId, SendError, SendStep, StepReply, TokenPreferences,
    TransferPlan, WalletCore,
};
use gasless_export_support::*;
use serde_json::{json, Value};

const SITE: &str = "https://app.example";
const AT: f64 = NOW as f64;

fn ask(dapp: &DappSession, method: &str, params: Option<&str>, id: u64) -> DappReply {
    let params = params.map(str::to_owned);
    let network = NetworkId::Mainnet;
    dapp.request(SITE.into(), method.into(), params, network, id)
        .unwrap()
}

fn pending(reply: DappReply) -> String {
    match reply {
        DappReply::Pending { approval_id } => approval_id,
        other => panic!("not pending: {other:?}"),
    }
}

/// `calls` asked for by `SITE` from the active account, approved with `strk` base units of STRK,
/// and run to its review: the card's id and the plan.
fn approved(
    core: &Arc<WalletCore>,
    dapp: &DappSession,
    calls: Value,
    strk: &str,
    node: &mut Node,
) -> (String, Arc<TransferPlan>) {
    let params = json!({ "calls": calls }).to_string();
    let card = pending(ask(dapp, "wallet_addInvokeTransaction", Some(&params), 1));
    let DappInvokeStart::Plan { plan } = dapp.approve_invoke(card.clone(), Some(strk.into()), AT)
    else {
        panic!("refused");
    };
    let first = plan.advance(StepReply::Start).unwrap();
    assert_eq!(run_until(&plan, core, node, first, never), SendStep::Review);
    (card, plan)
}

/// A Mainnet wallet connected to `SITE`.
fn connected(network: NetworkId) -> (tempfile::TempDir, Arc<WalletCore>, Arc<DappSession>) {
    let (dir, core) = wallet();
    let id = oz_id(&core, network, 0);
    core.select_account(id.clone()).unwrap();
    let dapp = DappSession::new(core.clone(), TokenPreferences::new(None));
    let card = pending(ask(&dapp, "wallet_requestAccounts", None, 100));
    dapp.approve_connect(card, id, AT);
    (dir, core, dapp)
}

/// The ETH transfer `typed_data` builds its user call from, as a site sends it.
fn eth_transfer() -> Value {
    json!([{ "contractAddress": ETH, "entrypoint": "transfer",
        "calldata": [ACCOUNT_1, AMOUNT, "0x0"] }])
}

#[test]
fn a_short_sites_batch_pays_in_usdc_and_answers_the_relays_hash() {
    let (_dir, core, dapp) = connected(NetworkId::Mainnet);
    let mut node = Node::new(NetworkId::Mainnet, true);
    let (card, plan) = approved(&core, &dapp, eth_transfer(), "0", &mut node);
    let (fee, offer) = offered(&plan);
    assert!(
        dapp.settle_invoke(card.clone()).is_empty(),
        "nothing chosen"
    );

    // The chosen token is the one the build asks for, and the STRK path is gone.
    let build = post(fee.choose(offer, Some(prices()), NOW).unwrap());
    let body: Value = serde_json::from_str(build.body.as_deref().unwrap()).unwrap();
    assert_eq!(body["method"], "paymaster_buildTransaction");
    assert_eq!(body["params"]["parameters"]["fee_mode"]["gas_token"], USDC);
    assert_eq!(plan.advance(StepReply::Confirm), Err(SendError::PlanClosed));
    assert!(dapp.settle_invoke(card.clone()).is_empty(), "still running");

    let typed = typed_data(AMOUNT, "0x3e8");
    let execute = post(fee.accept_submit_reply(built(&typed), NOW).unwrap());
    assert_eq!(method(&execute), "paymaster_executeTransaction");
    let submitted = fee
        .accept_submit_reply(result(json!({"transaction_hash": "0x7a1ce5"})), NOW)
        .unwrap();
    assert!(matches!(submitted, GaslessSubmitStep::Submitted { .. }));

    let padded = format!("0x{:0>64}", "7a1ce5");
    assert_eq!(
        dapp.settle_invoke(card.clone()),
        vec![DappSettled {
            request_id: 1,
            reply: DappReply::Result {
                json: format!(r#"{{"transaction_hash":"{padded}"}}"#),
            },
        }]
    );
    assert!(dapp.settle_invoke(card).is_empty());
    // The site's relay row, and the batch's activity row naming the signed fee.
    let relays = core.relay_signatures(account_id(&core));
    assert_eq!(relays.len(), 1);
    assert_eq!(relays[0].origin, SITE);
    let rows = core.activity(account_id(&core)).unwrap();
    let row = rows.iter().find(|row| row.hash == "0x7a1ce5").unwrap();
    assert_eq!(row.kind, ActivityKind::Invoke);
    assert_eq!(
        row.summary,
        "https://app.example submitted 1 call (network fee 0.001 USDC)"
    );
}

#[test]
fn a_build_that_is_not_the_reviewed_batch_is_refused_and_never_paid_in_strk() {
    let (_dir, core, dapp) = connected(NetworkId::Mainnet);
    let mut node = Node::new(NetworkId::Mainnet, true);
    let (card, plan) = approved(&core, &dapp, eth_transfer(), "0", &mut node);
    let (fee, offer) = offered(&plan);
    post(fee.choose(offer, Some(prices()), NOW).unwrap());
    // The gateway's build moves more than the site asked for.
    let refused = fee.accept_submit_reply(built(&typed_data("0x38d7ea4c68001", "0x3e8")), NOW);
    assert!(matches!(refused, Err(GaslessFeeError::Refused { .. })));
    assert_eq!(plan.advance(StepReply::Confirm), Err(SendError::PlanClosed));
    assert_eq!(plan.signatures_made(), 0);
    let settled = dapp.settle_invoke(card);
    let DappReply::Error { code, .. } = &settled[0].reply else {
        panic!("not an error: {settled:?}");
    };
    assert_eq!(*code, 163);
    assert!(core.relay_signatures(account_id(&core)).is_empty());
}

#[test]
fn a_grant_revoked_before_an_execute_repeat_leaves_no_row() {
    let (_dir, core, dapp) = connected(NetworkId::Mainnet);
    let mut node = Node::new(NetworkId::Mainnet, true);
    let (card, plan) = approved(&core, &dapp, eth_transfer(), "0", &mut node);
    let (fee, offer) = offered(&plan);
    post(fee.choose(offer, Some(prices()), NOW).unwrap());
    post(
        fee.accept_submit_reply(built(&typed_data(AMOUNT, "0x3e8")), NOW)
            .unwrap(),
    );
    assert_eq!(core.activity(account_id(&core)).unwrap().len(), 1);
    // The gateway never asked the relay, and the revoked grant refuses the repeat.
    dapp.revoke_origin(SITE.into(), None).unwrap();
    let unavailable = HttpOutcome {
        status: 503,
        retry_after: None,
        body: Some(br#"{"error":"screening_unavailable"}"#.to_vec()),
        timed_out: false,
    };
    assert!(matches!(
        fee.accept_submit_reply(unavailable, NOW),
        Err(GaslessFeeError::Refused { .. } | GaslessFeeError::Locked)
    ));
    assert!(core.activity(account_id(&core)).unwrap().is_empty());
    let settled = dapp.settle_invoke(card);
    assert!(matches!(settled[0].reply, DappReply::Error { .. }));
}

#[test]
fn a_grant_revoked_after_the_choice_signs_nothing_and_is_not_paid_in_strk() {
    // `executeInvokeApproval` resolves the site's grant before the gasless lane signs: a
    // revoked one is "origin not connected", which the page reads as UNKNOWN_ERROR.
    let (_dir, core, dapp) = connected(NetworkId::Mainnet);
    let mut node = Node::new(NetworkId::Mainnet, true);
    let (card, plan) = approved(&core, &dapp, eth_transfer(), "0", &mut node);
    let (fee, offer) = offered(&plan);
    post(fee.choose(offer, Some(prices()), NOW).unwrap());
    dapp.revoke_origin(SITE.into(), None).unwrap();
    let refused = fee.accept_submit_reply(built(&typed_data(AMOUNT, "0x3e8")), NOW);
    let Err(GaslessFeeError::Refused { reason, .. }) = refused else {
        panic!("not refused: {refused:?}");
    };
    assert_eq!(reason, "origin not connected");
    assert_eq!(plan.advance(StepReply::Confirm), Err(SendError::PlanClosed));
    assert!(core.relay_signatures(account_id(&core)).is_empty());
    assert!(core.activity(account_id(&core)).unwrap().is_empty());
    let settled = dapp.settle_invoke(card);
    let DappReply::Error { code, .. } = &settled[0].reply else {
        panic!("not an error: {settled:?}");
    };
    assert_eq!(*code, 163);
}

#[test]
fn a_lock_after_the_choice_is_locked_not_the_grants_refusal() {
    let (_dir, core, dapp) = connected(NetworkId::Mainnet);
    let mut node = Node::new(NetworkId::Mainnet, true);
    let (card, plan) = approved(&core, &dapp, eth_transfer(), "0", &mut node);
    let (fee, offer) = offered(&plan);
    post(fee.choose(offer, Some(prices()), NOW).unwrap());
    core.lock();
    let refused = fee.accept_submit_reply(built(&typed_data(AMOUNT, "0x3e8")), NOW);
    assert_eq!(refused, Err(GaslessFeeError::Locked));
    assert_eq!(plan.signatures_made(), 0);
    let settled = dapp.settle_invoke(card);
    let DappReply::Error { code, .. } = &settled[0].reply else {
        panic!("not an error: {settled:?}");
    };
    assert_eq!(*code, 163);
}

#[test]
fn no_choice_when_strk_covers_it_the_account_is_undeployed_or_the_batch_is_the_pools() {
    let (_dir, core, dapp) = connected(NetworkId::Mainnet);
    let offers = |plan: &Arc<TransferPlan>| {
        plan.clone()
            .gasless_offers(Some(prices()), balances(), NOW)
            .is_some()
    };
    let mut node = Node::new(NetworkId::Mainnet, true);
    let rich = "100000000000000000000";
    assert!(!offers(
        &approved(&core, &dapp, eth_transfer(), rich, &mut node).1
    ));
    let mut undeployed = Node::new(NetworkId::Mainnet, false);
    assert!(!offers(
        &approved(&core, &dapp, eth_transfer(), "0", &mut undeployed).1
    ));
    let pool = json!([{ "contractAddress": ETH, "entrypoint": "apply_actions", "calldata": [] }]);
    assert!(!offers(&approved(&core, &dapp, pool, "0", &mut node).1));
}

#[test]
fn sepolia_has_no_gasless_route() {
    let (_dir, core, dapp) = connected(NetworkId::Sepolia);
    let mut node = Node::new(NetworkId::Sepolia, true);
    let (_card, plan) = approved(&core, &dapp, eth_transfer(), "0", &mut node);
    assert!(plan
        .gasless_offers(Some(prices()), balances(), NOW)
        .is_none());
}
