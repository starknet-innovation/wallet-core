//! P18: a protected account's plan (`Authorization::PostQuantum`) reviews its fee with the
//! signer's validation floor (`withPqValidationGas`) and submits the composite signature
//! (`composePqAccountSignature`), its post-quantum part checked against the recorded key first.

use crate::plan_support;

use plan_support::node::*;
use plan_support::*;
use serde_json::Value;
use starknet_wallet_core::accounts::pq::{self, PqMode, PqScheme, PqSigner};
use starknet_wallet_core::send::plan::{Account, Authorization, Kind, Plan};
use starknet_wallet_core::send::types::{SendFailureCode as Code, SendStep, StepReply};
use starknet_wallet_core::Felt;

const RECIPIENT: &str = "0x123";

fn signer(mode: PqMode, index: u32) -> PqSigner {
    let phrase = capture("wire")["mnemonic"].as_str().unwrap().to_string();
    PqSigner {
        scheme: PqScheme::SlhDsa,
        mode,
        public_key: pq::pq_public_key(&phrase, None, PqScheme::SlhDsa, index).unwrap(),
        legacy_class: false,
    }
}

/// The published phrase's account 0, upgraded: deployed, so nothing is deployed from here.
fn protected(host: &Host, signer: PqSigner) -> Account {
    Account {
        authorization: Authorization::PostQuantum(signer),
        deployment: None,
        ..oz_account(host)
    }
}

fn reviewed(host: &Host, node: &mut Node, account: Account) -> Plan {
    let transfer = transfer(&account, RECIPIENT, &[]).unwrap();
    let mut plan = Plan::new(
        account,
        Kind::Transfer(Box::new(transfer)),
        bramble_core::SEND_POLICY,
    );
    let first = plan.advance(host, StepReply::Start).unwrap();
    assert_eq!(
        run_until(&mut plan, host, node, first, never),
        SendStep::Review
    );
    plan
}

fn spend(plan: &Plan) -> u128 {
    let fee = plan.current_review().unwrap().fee.clone().unwrap();
    fee.max_spend.parse().unwrap()
}

/// Confirms and returns the signed invoke's signature, unanswered.
fn submitted_signature(plan: &mut Plan, host: &Host, node: &mut Node) -> Vec<Felt> {
    let step = plan.advance(host, StepReply::Confirm).unwrap();
    let write = run_until(plan, host, node, step, |_, is_write| is_write);
    let (_, method, params, _) = parts(&write);
    assert_eq!(method, "starknet_addInvokeTransaction");
    params["invoke_transaction"]["signature"]
        .as_array()
        .unwrap()
        .iter()
        .map(|felt| f(felt.as_str().unwrap()))
        .collect()
}

fn l2_price(node: &Node) -> u128 {
    let price: &Value = &node.invoke_estimate["l2_gas_price"];
    u128::from_str_radix(price.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

#[test]
fn the_review_adds_the_validation_floor() {
    let host = Host::new();
    let mut node = Node::sepolia(true);
    let plain = spend(&reviewed(&host, &mut node, oz_account(&host)));
    let plan = reviewed(
        &host,
        &mut node,
        protected(&host, signer(PqMode::Hybrid, 0)),
    );
    let margin = bramble_core::SEND_POLICY.fee_margin_percent;
    let price = l2_price(&node) + l2_price(&node) * u128::from(margin) / 100;
    assert_eq!(spend(&plan), plain + 36_000_000 * price);
}

#[test]
fn a_hybrid_account_submits_stark_and_post_quantum_signatures() {
    let host = Host::new();
    let mut node = Node::sepolia(true);
    let signer = signer(PqMode::Hybrid, 0);
    let mut plan = reviewed(&host, &mut node, protected(&host, signer.clone()));
    let signature = submitted_signature(&mut plan, &host, &mut node);
    assert_eq!(signature.len(), 495);
    assert_eq!(signature[..2], [Felt::ONE, Felt::ONE]);
    let hash = *host.pq_signed.borrow().last().unwrap();
    assert_eq!(host.signed.borrow().last(), Some(&hash));
    let stark = starknet_wallet_core::sign_stark_hash(
        &derive_key(),
        &starknet_wallet_core::felt::canonical(&hash),
    )
    .unwrap();
    assert_eq!(signature[2..4], [f(&stark.r), f(&stark.s)]);
    assert!(pq::signature_is_valid(
        signer.scheme,
        &signer.public_key,
        &hash,
        &signature[4..]
    ));
}

#[test]
fn a_post_quantum_only_account_signs_no_stark_pair() {
    let host = Host::new();
    let mut node = Node::sepolia(true);
    let mut plan = reviewed(
        &host,
        &mut node,
        protected(&host, signer(PqMode::PqOnly, 0)),
    );
    let signature = submitted_signature(&mut plan, &host, &mut node);
    assert_eq!(signature.len(), 493);
    assert_eq!(signature[..2], [Felt::ONE, Felt::ONE]);
    assert!(host.signed.borrow().is_empty());
}

#[test]
fn a_signature_the_recorded_key_refuses_never_leaves() {
    let host = Host::new();
    let mut node = Node::sepolia(true);
    // The record names index 1's key; the host signs with index 0's.
    let mut plan = reviewed(
        &host,
        &mut node,
        protected(&host, signer(PqMode::Hybrid, 1)),
    );
    let step = plan.advance(&host, StepReply::Confirm).unwrap();
    let end = run_until(&mut plan, &host, &mut node, step, |_, is_write| {
        assert!(!is_write, "a refused signature was sent");
        false
    });
    assert_eq!(failure(end).code, Code::SigningFailed);
    assert!(host.records.borrow().is_empty());
}

fn derive_key() -> starknet_wallet_core::SecretFelt {
    let phrase = capture("wire")["mnemonic"].as_str().unwrap().to_string();
    starknet_wallet_core::derive_starknet_keypair(&phrase, 0, 0, None)
        .unwrap()
        .private_key
}
