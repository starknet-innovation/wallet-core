//! P18 through `WalletCore`: a v15 vault whose OpenZeppelin account 0 is protected by a signer
//! the phrase derives (SLH-DSA, upgraded in place) operates it. Its transfer reviews with the
//! validation floor and submits the composite; every Stark-only signature for it stays refused.
//! A signer the phrase does not derive, a Falcon signer (Krusty's crates.io build does not sign
//! Falcon-512) and a pending turn-on keep the account, as before.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::common;
use crate::send_support::{rpc_parts, rpc_reply, Node, STRK};
use crate::vault_v13_support::{fixture, full, text};

use std::sync::Arc;

use bramble_core::testing::seal_container_vault;
use bramble_core::{
    DappReply, DappSession, NetworkId, SendStep, StepReply, TokenPreferences, TransferRequest,
    UnusableReason, WalletCore,
};
use common::dapp::{code, typed_data, SITE};
use common::{core, PASSWORD};
use serde_json::{json, Value};
use starknet_wallet_core::accounts::pq::{self, PqScheme};
use starknet_wallet_core::{felt, Felt};

/// G4's OpenZeppelin account 0 on Mainnet.
fn account_0() -> String {
    text(&full()["accounts"][0]["id"])
}

fn phrase() -> String {
    text(&fixture()["mnemonic"])
}

fn slh_key(index: u32) -> Vec<String> {
    pq::pq_public_key(&phrase(), None, PqScheme::SlhDsa, index)
        .unwrap()
        .iter()
        .map(felt::canonical)
        .collect()
}

fn with_signer(signer: Value) -> Value {
    let mut payload = full();
    payload["schemaVersion"] = 15.into();
    payload["pqSigners"] = json!({ account_0(): signer });
    payload
}

fn slh_signer(mode: u8, index: u32) -> Value {
    json!({ "mode": mode, "origin": "upgraded", "publicKey": slh_key(index), "scheme": 1 })
}

fn unlocked(payload: &Value) -> (tempfile::TempDir, Arc<WalletCore>) {
    let (dir, _clock, core) = core();
    let path = dir.path().to_string_lossy().to_string();
    seal_container_vault(&path, PASSWORD, 15, &payload.to_string()).unwrap();
    core.unlock(PASSWORD.into()).unwrap();
    (dir, core)
}

fn operated(core: &WalletCore, id: &str) -> bool {
    let listed = core.all_account_records().unwrap();
    let unusable = core.unusable_accounts().unwrap();
    let kept = unusable.iter().find(|a| a.id == id);
    match listed.iter().any(|record| record.id == id) {
        true => kept.is_none(),
        false => {
            assert_eq!(kept.unwrap().reason, UnusableReason::QuantumProtected);
            false
        }
    }
}

#[test]
fn a_signer_the_phrase_derives_is_operated_and_signs_nothing_stark_only() {
    let (_dir, core) = unlocked(&with_signer(slh_signer(1, 0)));
    assert!(operated(&core, &account_0()));
    core.select_account(account_0()).unwrap();
    assert!(core
        .sign_hash_for_account(account_0(), "0x1".into())
        .is_err());
}

/// A typed-data request for account 0 from `SITE`, which the vault already grants it.
fn sign_request(core: &Arc<WalletCore>) -> DappReply {
    core.select_account(account_0()).unwrap();
    let document = typed_data("SN_MAIN", "Mail");
    DappSession::new(core.clone(), TokenPreferences::new(None))
        .request(
            SITE.into(),
            "wallet_signTypedData".into(),
            Some(format!(r#"{{"typed_data":{document}}}"#)),
            NetworkId::Mainnet,
            1,
        )
        .unwrap()
}

/// SNIP-12 with the composite is not ported: the site is refused at once, not after a card whose
/// approval could sign nothing.
#[test]
fn a_protected_accounts_typed_data_is_refused_before_a_card() {
    let (_dir, core) = unlocked(&with_signer(slh_signer(1, 0)));
    assert_eq!(code(&sign_request(&core)), 163);
    // The same account unprotected gets its card.
    let mut plain = full();
    plain["schemaVersion"] = 15.into();
    let (_dir, core) = unlocked(&plain);
    assert!(matches!(sign_request(&core), DappReply::Pending { .. }));
}

#[test]
fn any_other_signer_keeps_the_account() {
    let falcon: Vec<String> = (1..=29).map(|n| format!("0x{n:x}")).collect();
    let mut pending = with_signer(slh_signer(1, 0));
    pending["pqPending"] = json!({ account_0(): {
        "mode": 1, "publicKey": slh_key(0), "scheme": 1, "since": 1765400000000_u64,
        "transactionHash": "0x1",
    }});
    for payload in [
        // Index 1's key on account 0.
        with_signer(slh_signer(1, 1)),
        with_signer(json!({ "mode": 1, "origin": "upgraded", "publicKey": falcon, "scheme": 2 })),
        pending,
    ] {
        let (_dir, core) = unlocked(&payload);
        assert!(!operated(&core, &account_0()));
    }
}

fn request() -> TransferRequest {
    TransferRequest {
        network: NetworkId::Mainnet,
        account_id: account_0(),
        token_address: STRK.into(),
        recipient: "0x123".into(),
        amount: "1.5".into(),
        fee_balance: Some("100000000000000000000".into()),
        tracked_tokens: vec![],
    }
}

/// Answers the plan from `node` until its first write, which it returns unanswered.
fn until_write(plan: &bramble_core::TransferPlan, node: &mut Node, mut step: SendStep) -> SendStep {
    loop {
        match &step {
            SendStep::Rpc { is_write: true, .. } => return step,
            SendStep::Rpc { .. } => {
                let (id, method, params, _) = rpc_parts(&step);
                step = plan
                    .advance(rpc_reply(id, &node.reply(&method, &params, None)))
                    .unwrap();
            }
            _ => return step,
        }
    }
}

#[test]
fn a_protected_transfer_submits_the_composite() {
    for (mode, length) in [(1, 495), (2, 493)] {
        let (_dir, core) = unlocked(&with_signer(slh_signer(mode, 0)));
        let mut node = Node::new(NetworkId::Mainnet, true);
        let plan = core.clone().prepare_transfer(request()).unwrap();
        let review = until_write(&plan, &mut node, plan.advance(StepReply::Start).unwrap());
        assert_eq!(review, SendStep::Review);
        let write = until_write(&plan, &mut node, plan.advance(StepReply::Confirm).unwrap());
        let (_, method, params, _) = rpc_parts(&write);
        assert_eq!(method, "starknet_addInvokeTransaction");
        let signature: Vec<Felt> = params["invoke_transaction"]["signature"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| felt::parse(f.as_str().unwrap()).unwrap())
            .collect();
        assert_eq!(signature.len(), length, "mode {mode}");
        assert_eq!(signature[..2], [Felt::ONE, Felt::ONE]);
        let hash = core.activity(account_0()).unwrap()[0].hash.clone();
        let key: Vec<Felt> = slh_key(0).iter().map(|f| felt::parse(f).unwrap()).collect();
        assert!(pq::signature_is_valid(
            PqScheme::SlhDsa,
            &key,
            &felt::parse(&hash).unwrap(),
            &signature[length - 491..],
        ));
    }
}
