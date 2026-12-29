//! `wallet_addInvokeTransaction` from a presented Argent multisig (`src/dapp_multisig_invoke.rs`)
//! against a canned node, after the extension's
//! `tests/background/provider/multisig-dapp-invoke.test.ts`: threshold 1 submits through the plan
//! as the multisig, signed by this wallet's member, only once the chain shows a threshold of 1 and
//! the member among the signers; a higher threshold stores a proposal, broadcasts nothing, and the
//! page is told so; a Ledger member signs typed data on its device.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use std::sync::Arc;

use crate::common;
use crate::dapp_multisig::*;
use crate::multisig_support::class;
use crate::send_support::{reads_ahead, rpc_parts, rpc_reply, sepolia, Node};

use bramble_core::{
    DappCard, DappInvokeStart, DappReply, DappSession, IntentState, MultisigTxStep,
    SendFailureCode, SendStep, StepReply, TokenPreferences, TransferPlan, WalletCore,
};
use common::dapp::*;
use common::ledger_device::Device;
use serde_json::Value;
use starknet_wallet_core::{kms, sign_stark_hash};

const FEE_BALANCE: &str = "100000000000000000000";
const PROPOSAL_SAVED: &str = "Multisig proposal saved. It was not submitted.";

/// The multisig's reads from `chain`; nonce, estimates and the write from `node`.
fn answer(node: &mut Node, chain: &Chain, core: &WalletCore, step: &SendStep) -> StepReply {
    let (id, method, params, is_write) = rpc_parts(step);
    if matches!(
        method.as_str(),
        "starknet_blockHashAndNumber" | "starknet_getClassHashAt" | "starknet_call"
    ) {
        let SendStep::Rpc { body, .. } = step else {
            unreachable!()
        };
        return StepReply::Rpc {
            id,
            body: chain.reply(id, body),
            now_ms: NOW as u64,
            status: None,
            url: None,
        };
    }
    // The pending row is filed under the multisig before the write leaves.
    let signed = is_write.then(|| core.activity(multisig_id()).unwrap()[0].hash.clone());
    rpc_reply(id, &node.reply(&method, &params, signed.as_deref()))
}

/// Answers every RPC until a step that is not one; returns it, with every request sent.
fn run(
    plan: &TransferPlan,
    core: &WalletCore,
    node: &mut Node,
    chain: &Chain,
    mut step: SendStep,
    sent: &mut Vec<Value>,
) -> SendStep {
    loop {
        match &step {
            SendStep::Rpc { body, .. } => {
                sent.push(serde_json::from_str(body).unwrap());
                let reply = answer(node, chain, core, &step);
                let reads = reads_ahead(plan, |read, body| {
                    sent.push(serde_json::from_str(body).unwrap());
                    answer(node, chain, core, read)
                });
                step = plan.advance_with(reply, reads).unwrap();
            }
            SendStep::Wait { .. } => step = plan.advance(StepReply::WaitElapsed).unwrap(),
            _ => return step,
        }
    }
}

fn invoke_card(dapp: &DappSession) -> String {
    pending_id(ask(dapp, "wallet_addInvokeTransaction", invoke(1), 5))
}

fn plan_of(start: DappInvokeStart) -> Arc<TransferPlan> {
    match start {
        DappInvokeStart::Plan { plan } => plan,
        other => panic!("no plan: {}", start_name(&other)),
    }
}

fn start_name(start: &DappInvokeStart) -> &'static str {
    match start {
        DappInvokeStart::Plan { .. } => "plan",
        DappInvokeStart::Settled { .. } => "settled",
        DappInvokeStart::MultisigRead { .. } => "read",
        DappInvokeStart::MultisigProposal { .. } => "proposal",
    }
}

fn settled_refusal(start: DappInvokeStart) -> (i64, String) {
    match start {
        DappInvokeStart::Settled { settled } => refusal(&settled[0].reply),
        other => panic!("not refused: {}", start_name(&other)),
    }
}

// "a threshold-1 invoke is signed by the local member and submitted under the reviewed fee"
#[test]
pub(crate) fn a_one_signer_multisig_submits_the_batch_signed_by_its_member() {
    let (_dir, core, dapp) = presenting(1);
    connect(&dapp);
    let card = invoke_card(&dapp);
    let listed = dapp.pending_approvals(NOW);
    let DappCard::Invoke {
        account_id,
        address,
        multisig_threshold,
        ..
    } = &listed[0].card
    else {
        panic!("not an invoke card");
    };
    assert_eq!(account_id, &multisig_id());
    assert_eq!(address, MULTISIG);
    assert_eq!(*multisig_threshold, Some(1));

    let plan = plan_of(dapp.approve_invoke(card.clone(), Some(FEE_BALANCE.into()), NOW));
    let own = own_key(&core);
    let chain = multisig_chain(class().class_hash(), 1, std::slice::from_ref(&own));
    let (mut node, mut sent) = (sepolia(true), Vec::new());
    let first = plan.advance(StepReply::Start).unwrap();
    assert_eq!(
        run(&plan, &core, &mut node, &chain, first, &mut sent),
        SendStep::Review
    );
    assert_eq!(plan.signatures_made(), 0);
    // The estimate validates the multisig's query signature over its one signer.
    let estimate = sent
        .iter()
        .find(|body| body["method"] == "starknet_estimateFee")
        .unwrap();
    let query = &estimate["params"]["request"][0];
    assert_eq!(
        query["sender_address"].as_str().map(felt),
        Some(felt(MULTISIG))
    );
    let query_signature: Vec<_> = query["signature"].as_array().unwrap().iter().collect();
    assert_eq!(query_signature.len(), 5);
    assert_eq!(felt(query_signature[2].as_str().unwrap()), felt(&own));
    assert!(estimate["params"]["simulation_flags"]
        .as_array()
        .unwrap()
        .iter()
        .all(|flag| flag != "SKIP_VALIDATE"));

    sent.clear();
    let step = plan.advance(StepReply::Confirm).unwrap();
    let SendStep::Broadcast { hash } = run(&plan, &core, &mut node, &chain, step, &mut sent) else {
        panic!("no broadcast");
    };
    // The class, threshold and signers were read again before the member signed.
    let calls = sent.iter().filter(|body| body["method"] == "starknet_call");
    assert_eq!(calls.count(), 2);
    let write = sent
        .iter()
        .find(|body| body["method"] == "starknet_addInvokeTransaction")
        .unwrap();
    let tx = &write["params"]["invoke_transaction"];
    assert_eq!(
        tx["sender_address"].as_str().map(felt),
        Some(felt(MULTISIG))
    );
    let signature: Vec<_> = tx["signature"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| felt(value.as_str().unwrap()))
        .collect();
    assert_eq!(&signature[..3], &[felt("0x1"), felt("0x0"), felt(&own)]);
    assert!(kms::stark_signature_is_valid(
        &felt(&own),
        &felt(&hash),
        &signature[3],
        &signature[4]
    ));
    let padded = format!("0x{:0>64}", hash.trim_start_matches("0x"));
    let settled = dapp.settle_invoke(card);
    assert_eq!(
        settled[0].reply,
        DappReply::Result {
            json: format!(r#"{{"transaction_hash":"{padded}"}}"#),
        }
    );
}

#[test]
pub(crate) fn a_one_signer_plan_signs_nothing_once_the_chain_needs_two_signers() {
    let (_dir, core, dapp) = presenting(1);
    connect(&dapp);
    let card = invoke_card(&dapp);
    let plan = plan_of(dapp.approve_invoke(card.clone(), Some(FEE_BALANCE.into()), NOW));
    let keys = [own_key(&core), STRANGER.to_string()];
    let chain = multisig_chain(class().class_hash(), 2, &keys);
    let (mut node, mut sent) = (sepolia(true), Vec::new());
    let first = plan.advance(StepReply::Start).unwrap();
    let SendStep::Failed { failure } = run(&plan, &core, &mut node, &chain, first, &mut sent)
    else {
        panic!("not refused");
    };
    assert_eq!(failure.code, SendFailureCode::MultisigAuthorityChanged);
    assert_eq!(plan.signatures_made(), 0);
    assert!(sent
        .iter()
        .all(|body| body["method"] != "starknet_estimateFee"));
    assert_eq!(
        refusal(&dapp.settle_invoke(card)[0].reply),
        (
            163,
            "This multisig changed since this request was reviewed.".into()
        )
    );
}

/// A threshold-1 card whose chain still shows a threshold of 1 but other signers than stored.
fn refused_once_the_chain_shows(keys: impl Fn(&WalletCore) -> Vec<String>) {
    let (_dir, core, dapp) = presenting(1);
    connect(&dapp);
    let card = invoke_card(&dapp);
    let plan = plan_of(dapp.approve_invoke(card, None, NOW));
    let chain = multisig_chain(class().class_hash(), 1, &keys(&core));
    let (mut node, mut sent) = (sepolia(true), Vec::new());
    let first = plan.advance(StepReply::Start).unwrap();
    let step = run(&plan, &core, &mut node, &chain, first, &mut sent);
    assert!(matches!(
        step,
        SendStep::Failed { failure } if failure.code == SendFailureCode::MultisigAuthorityChanged
    ));
    assert_eq!(plan.signatures_made(), 0);
}

#[test]
pub(crate) fn a_one_signer_plan_signs_nothing_when_the_member_left_the_signers() {
    refused_once_the_chain_shows(|_| vec![STRANGER.to_string()]);
}

// "refuses when the live signer set no longer matches the watched record"
#[test]
fn a_one_signer_plan_signs_nothing_once_the_chain_gained_a_signer() {
    refused_once_the_chain_shows(|core| vec![own_key(core), STRANGER.to_string()]);
}

#[test]
fn a_one_signer_multisig_without_a_local_member_refuses_at_approval() {
    let (dir, _clock, core) = common::imported();
    save(dir.path(), &[STRANGER], 1);
    core.set_selected_multisig(Some(multisig_id())).unwrap();
    let dapp = DappSession::new(core.clone(), TokenPreferences::new(None));
    connect(&dapp);
    let card = invoke_card(&dapp);
    assert_eq!(
        settled_refusal(dapp.approve_invoke(card, None, NOW)),
        (
            163,
            "This wallet doesn't hold a signer for this multisig.".into()
        )
    );
}

#[test]
fn a_card_whose_stored_threshold_changed_is_refused() {
    let (dir, core, dapp) = presenting(1);
    connect(&dapp);
    let card = invoke_card(&dapp);
    save(dir.path(), &[&own_key(&core), STRANGER], 2);
    assert_eq!(
        settled_refusal(dapp.approve_invoke(card, None, NOW)),
        (
            163,
            "This multisig changed since this request was reviewed.".into()
        )
    );
}

#[test]
fn an_invoke_to_the_multisig_itself_is_refused_before_a_card() {
    let (_dir, _core, dapp) = presenting(1);
    connect(&dapp);
    let params = format!(
        r#"{{"calls":[{{"contractAddress":"{MULTISIG}","entrypoint":"change_threshold","calldata":["0x1"]}}]}}"#
    );
    let reply = ask(&dapp, "wallet_addInvokeTransaction", Some(params), 5);
    assert_eq!(code(&reply), 163);
    assert!(dapp.pending_approvals(NOW).is_empty());
}

/// Drives a proposal's reads from `node` until it ends; panics on a write.
fn run_proposal(
    proposal: &bramble_core::MultisigProposal,
    node: &mut Node,
    mut step: MultisigTxStep,
) -> MultisigTxStep {
    loop {
        let MultisigTxStep::Rpc {
            id, body, is_write, ..
        } = &step
        else {
            return step;
        };
        assert!(!is_write, "a proposal never writes");
        let sent: Value = serde_json::from_str(body).unwrap();
        let reply = node.reply(sent["method"].as_str().unwrap(), &sent["params"], None);
        step = proposal.advance(rpc_reply(*id, &reply)).unwrap();
    }
}

// "a higher threshold saves an intent and tells the site it was not submitted"
#[test]
fn a_higher_threshold_stores_a_proposal_and_tells_the_site() {
    let (_dir, core, dapp) = presenting(2);
    connect(&dapp);
    let card = invoke_card(&dapp);
    let DappCard::Invoke {
        multisig_threshold, ..
    } = &dapp.pending_approvals(NOW)[0].card
    else {
        panic!("not an invoke card");
    };
    assert_eq!(*multisig_threshold, Some(2));
    let DappInvokeStart::MultisigRead { read } = dapp.approve_invoke(card.clone(), None, NOW)
    else {
        panic!("no read");
    };
    let keys = [own_key(&core), STRANGER.to_string()];
    let chain = multisig_chain(class().class_hash(), 2, &keys);
    while let Some(request) = read.next_request() {
        read.accept_response(request.id, chain.reply(request.id, &request.body))
            .unwrap();
    }
    assert!(dapp.settle_invoke(card.clone()).is_empty());
    let DappInvokeStart::MultisigProposal {
        proposal,
        signer_account_id,
    } = dapp.propose_invoke(card.clone(), read)
    else {
        panic!("no proposal");
    };
    assert_eq!(signer_account_id, Some(common::account_id(&core)));
    let mut node = sepolia(true);
    let first = proposal.advance(StepReply::Start).unwrap();
    let MultisigTxStep::Proposed { intent_id } = run_proposal(&proposal, &mut node, first) else {
        panic!("not proposed");
    };
    assert_eq!(
        refusal(&dapp.settle_invoke(card)[0].reply),
        (163, PROPOSAL_SAVED.into())
    );
    let intents = core.multisig_intents(multisig_id()).unwrap();
    assert_eq!(intents.len(), 1);
    assert_eq!(intents[0].id, intent_id);
    assert_eq!(intents[0].state, IntentState::Collecting);
    assert!(intents[0].signed_public_keys.is_empty());
    assert_eq!(intents[0].calls.len(), 1);
    // Nothing was broadcast and nothing filed as sent.
    assert!(core.activity(multisig_id()).unwrap().is_empty());
}

#[test]
fn a_proposal_is_refused_when_the_chain_signers_changed() {
    let (_dir, core, dapp) = presenting(2);
    connect(&dapp);
    let card = invoke_card(&dapp);
    let DappInvokeStart::MultisigRead { read } = dapp.approve_invoke(card.clone(), None, NOW)
    else {
        panic!("no read");
    };
    let chain = multisig_chain(class().class_hash(), 1, &[own_key(&core)]);
    while let Some(request) = read.next_request() {
        read.accept_response(request.id, chain.reply(request.id, &request.body))
            .unwrap();
    }
    assert_eq!(
        settled_refusal(dapp.propose_invoke(card, read)),
        (
            163,
            "This multisig changed since this request was reviewed.".into()
        )
    );
    assert!(core.multisig_intents(multisig_id()).unwrap().is_empty());
}

/// A wallet whose Ledger account (`ledger_key`) is the one signer of the presented multisig.
fn ledger_member() -> (tempfile::TempDir, Arc<WalletCore>, DappSession) {
    let (dir, _clock, core) = common::imported();
    add_ledger(&core, &ledger_key());
    let ledger = sign_stark_hash(&ledger_key(), "0x1").unwrap().public_key;
    save(dir.path(), &[&ledger], 1);
    core.set_selected_multisig(Some(multisig_id())).unwrap();
    let dapp = Arc::try_unwrap(DappSession::new(core.clone(), TokenPreferences::new(None)))
        .ok()
        .unwrap();
    connect(&dapp);
    (dir, core, dapp)
}

// "a Ledger member signs the multisig's typed data on its device"
#[test]
fn a_ledger_member_signs_typed_data_on_its_device() {
    let (_dir, _core, dapp) = ledger_member();
    let ledger = sign_stark_hash(&ledger_key(), "0x1").unwrap().public_key;
    let document = sepolia_mail();
    let card = pending_id(sign_request(&dapp, SITE, &document, 5));
    let chain = multisig_chain(class().class_hash(), 1, std::slice::from_ref(&ledger));
    let mut device = Device::holding(ledger_key());
    let step = dapp.approve_sign_typed_data(card.clone(), multisig_id(), NOW);
    let reply = settled_reply(drive(&dapp, &card, step, &chain, Some(&mut device)));
    let signature = signature(&reply);
    assert_eq!(
        &signature[..3],
        &["1".to_string(), "0".into(), ledger.clone()]
    );
    let hash = kms::typed_data_message_hash(&document, &felt(MULTISIG)).unwrap();
    let (r, s) = (felt(&signature[3]), felt(&signature[4]));
    assert!(kms::stark_signature_is_valid(&felt(&ledger), &hash, &r, &s));
    assert!(device.apdus > 0);
}

// "a Ledger member's threshold-1 invoke is signed on its device"
#[test]
fn a_ledger_members_invoke_is_signed_on_its_device() {
    let (_dir, core, dapp) = ledger_member();
    let ledger = sign_stark_hash(&ledger_key(), "0x1").unwrap().public_key;
    let card = invoke_card(&dapp);
    let plan = plan_of(dapp.approve_invoke(card, Some(FEE_BALANCE.into()), NOW));
    let chain = multisig_chain(class().class_hash(), 1, std::slice::from_ref(&ledger));
    let (mut node, mut sent) = (sepolia(true), Vec::new());
    let first = plan.advance(StepReply::Start).unwrap();
    assert_eq!(
        run(&plan, &core, &mut node, &chain, first, &mut sent),
        SendStep::Review
    );
    let mut step = plan.advance(StepReply::Confirm).unwrap();
    let mut device = Device::holding(ledger_key());
    loop {
        step = match run(&plan, &core, &mut node, &chain, step, &mut sent) {
            SendStep::Device {
                apdu,
                account_address,
                ..
            } => {
                assert_eq!(felt(&account_address), felt(MULTISIG));
                let reply = device.answer(&apdu);
                plan.advance(StepReply::Device { reply }).unwrap()
            }
            other => break step = other,
        };
    }
    let SendStep::Broadcast { hash } = step else {
        panic!("no broadcast: {step:?}");
    };
    assert!(device.apdus > 0);
    let write = sent
        .iter()
        .find(|body| body["method"] == "starknet_addInvokeTransaction")
        .unwrap();
    let signature: Vec<_> = write["params"]["invoke_transaction"]["signature"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| felt(value.as_str().unwrap()))
        .collect();
    assert_eq!(&signature[..3], &[felt("0x1"), felt("0x0"), felt(&ledger)]);
    assert!(kms::stark_signature_is_valid(
        &felt(&ledger),
        &felt(&hash),
        &signature[3],
        &signature[4]
    ));
}

#[test]
fn a_one_signer_plan_signs_nothing_once_the_multisig_is_no_longer_presented() {
    let (_dir, core, dapp) = presenting(1);
    connect(&dapp);
    let card = invoke_card(&dapp);
    let plan = plan_of(dapp.approve_invoke(card, Some(FEE_BALANCE.into()), NOW));
    let chain = multisig_chain(class().class_hash(), 1, &[own_key(&core)]);
    let (mut node, mut sent) = (sepolia(true), Vec::new());
    let first = plan.advance(StepReply::Start).unwrap();
    assert_eq!(
        run(&plan, &core, &mut node, &chain, first, &mut sent),
        SendStep::Review
    );
    // The site now sees the vault account again: the multisig's plan must not sign for it.
    core.set_selected_multisig(None).unwrap();
    let step = plan.advance(StepReply::Confirm).unwrap();
    let step = run(&plan, &core, &mut node, &chain, step, &mut sent);
    assert!(
        matches!(&step, SendStep::Failed { failure } if failure.code == SendFailureCode::Locked),
        "{step:?}"
    );
    assert_eq!(plan.signatures_made(), 0);
}
