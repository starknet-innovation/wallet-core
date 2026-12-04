//! `refresh_multisig`, the extension's `refreshMultisig` (`multisig-ops.ts:405-470`), on the
//! Sepolia fixture multisig (threshold 2 of 3, saved as its deployment): this wallet's own
//! accepted signer change is taken up once the chain shows it
//! (`background-argent-multisig-config.test.ts:23-119`), open intents on another authority go
//! stale before anyone signs, a deployment the chain matches becomes `currentConfig`, and a read
//! that is not `Available` writes nothing.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::multisig_support;
use crate::multisig_tx_support;

use bramble_core::{
    IntentState, MultisigAuthorityRead, MultisigAuthorityStatus, MultisigIntent,
    MultisigProposalRequest, MultisigTxStep, NetworkId, SendStep, StaleReason, StepReply, TxStatus,
};
use multisig_support::{fixture, rpc_reply};
use multisig_tx_support::*;
use serde_json::{json, Value};

fn sepolia() -> Wallet {
    wallet(&fixture()["networks"][0])
}

/// The intents as stored, read without `multisig_intents`, which settles them first.
fn stored_intent(wallet: &Wallet, id: &str) -> Value {
    let text = std::fs::read_to_string(wallet.dir.path().join("multisig-intents.json")).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    file["intents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|intent| intent["id"] == id)
        .unwrap()
        .clone()
}

fn stored_record(wallet: &Wallet) -> Value {
    let text = std::fs::read_to_string(wallet.dir.path().join("multisigs.json")).unwrap();
    serde_json::from_str::<Value>(&text).unwrap()["records"][0].clone()
}

/// The signer fixture's `change_threshold` to 3, proposed and signed by the fixture co-signers.
fn ready_threshold_change(wallet: &Wallet) -> MultisigIntent {
    let path = format!(
        "{}/tests/fixtures/extension-multisig-transactions-signers.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let signers: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let case = &signers["cases"][1];
    assert_eq!(
        case["change"],
        json!({"kind": "change_threshold", "threshold": 3})
    );
    let proposal = wallet
        .core
        .clone()
        .propose_multisig_transaction(
            wallet.current_authority(),
            MultisigProposalRequest::ChangeSigners {
                change: serde_json::from_value(case["change"].clone()).unwrap(),
            },
            wallet.tokens(),
            false,
        )
        .unwrap();
    let step = proposal.advance(StepReply::Start).unwrap();
    let MultisigTxStep::Proposed { .. } = drive(step, &phase(&case["prepare"]), |reply| {
        proposal.advance(reply).unwrap()
    }) else {
        panic!("not proposed");
    };
    let mut intent = proposal.intent().unwrap();
    for index in wallet.net["proposal"]["cosignerAccountIndexes"]
        .as_array()
        .unwrap()
    {
        intent = wallet.sign(&intent, index.as_u64().unwrap());
    }
    assert_eq!(intent.state, IntentState::Ready);
    intent
}

/// Submits `ready`, the node accepting the write under its own hash.
fn submit(wallet: &Wallet, ready: &MultisigIntent) -> String {
    let submission = wallet
        .core
        .clone()
        .submit_multisig_intent(ready.id.clone(), wallet.current_state(ready))
        .unwrap();
    let chain_id = phase(&wallet.net["proposal"]["submit"])[0]["reply"].clone();
    let mut step = submission.advance(StepReply::Start).unwrap();
    while let MultisigTxStep::Rpc { id, body, .. } = &step {
        let sent: Value = serde_json::from_str(body).unwrap();
        let reply = match sent["method"].as_str().unwrap() {
            "starknet_chainId" => rpc_reply(*id, &chain_id),
            "starknet_addInvokeTransaction" => rpc_reply(
                *id,
                &json!({"result": {"transaction_hash": ready.transaction_hash}}),
            ),
            method => panic!("unexpected {method}"),
        };
        step = submission.advance(reply).unwrap();
    }
    let MultisigTxStep::Submitted { hash } = step else {
        panic!("{step:?}");
    };
    hash
}

/// Refreshes the multisig's activity row for `hash` to accepted.
fn accept(wallet: &Wallet, hash: String) {
    let refresh = wallet
        .core
        .clone()
        .refresh_activity(wallet.multisig_id(), hash)
        .unwrap();
    let SendStep::Rpc { id, .. } = refresh.advance(StepReply::Start).unwrap() else {
        panic!("expected the status read");
    };
    let accepted = json!({"jsonrpc": "2.0", "id": id, "result":
        {"finality_status": "ACCEPTED_ON_L2", "execution_status": "SUCCEEDED"}});
    let step = refresh
        .advance(StepReply::Rpc {
            id,
            body: accepted.to_string(),
            now_ms: 0,
        })
        .unwrap();
    let SendStep::Rpc { id, .. } = step else {
        panic!("expected the receipt read");
    };
    let failed = json!({"jsonrpc": "2.0", "id": id, "error": {"code": 29, "message": "x"}});
    let step = refresh
        .advance(StepReply::Rpc {
            id,
            body: failed.to_string(),
            now_ms: 0,
        })
        .unwrap();
    assert!(matches!(
        step,
        SendStep::Finished {
            status: TxStatus::Accepted,
            ..
        }
    ));
}

/// `config.test.ts:23-108`: the change is taken up only once it is accepted and the chain shows
/// it; the stored configuration then follows, and the intent is accepted.
#[test]
fn a_refresh_takes_up_an_accepted_signer_change() {
    let wallet = sepolia();
    let guids = wallet.guids();
    let ready = ready_threshold_change(&wallet);
    let hash = submit(&wallet, &ready);

    // Sent but not yet accepted: the chain's new threshold is not taken up.
    let view = wallet
        .core
        .refresh_multisig(wallet.authority(3, &guids), None)
        .unwrap();
    assert_eq!(view.threshold, Some(2));
    assert!(stored_record(&wallet).get("currentConfig").is_none());

    accept(&wallet, hash);
    // Accepted, but the chain still holds threshold 2 (`:91-100`): the deployment it matches is
    // stored as the current configuration, and nothing else moves.
    let view = wallet
        .core
        .refresh_multisig(wallet.current_authority(), None)
        .unwrap();
    assert_eq!(view.threshold, Some(2));
    assert!(view.has_current_config);

    // The chain shows the change (`:101-108`).
    let view = wallet
        .core
        .refresh_multisig(wallet.authority(3, &guids), None)
        .unwrap();
    assert_eq!(view.threshold, Some(3));
    let record = stored_record(&wallet);
    assert_eq!(record["currentConfig"]["threshold"], json!(3));
    assert_eq!(
        record["currentConfig"]["signerPublicKeys"],
        record["deployment"]["signerPublicKeys"]
    );
    assert_eq!(
        stored_intent(&wallet, &ready.id)["state"],
        json!("accepted")
    );
}

/// `markChangedIntentsStale` on refresh: a collecting intent frozen on threshold 2 is stale for
/// `Config` once the chain holds threshold 1, before anyone signs it; a change nobody here
/// proposed keeps the stored keys.
#[test]
fn a_refresh_marks_intents_on_another_authority_stale() {
    let wallet = sepolia();
    let collecting = wallet.propose();
    assert_eq!(collecting.state, IntentState::Collecting);
    let view = wallet
        .core
        .refresh_multisig(wallet.authority(1, &wallet.guids()), None)
        .unwrap();
    assert_eq!(view.threshold, Some(2));
    assert!(!view.has_current_config);
    let intent = stored_intent(&wallet, &collecting.id);
    assert_eq!(intent["state"], json!("stale"));
    assert_eq!(intent["staleReason"], json!("config"));
    let listed = wallet.core.multisig_intents(wallet.multisig_id()).unwrap();
    assert_eq!(listed[0].stale_reason, Some(StaleReason::Config));

    // The same authority as the snapshot leaves an open intent as it is.
    let other = sepolia();
    let open = other.propose();
    other
        .core
        .refresh_multisig(other.current_authority(), None)
        .unwrap();
    assert_eq!(
        stored_intent(&other, &open.id)["state"],
        json!("collecting")
    );
}

/// `refreshMultisig` with no configuration read (`:423-442`) writes nothing, and only a saved
/// multisig is refreshed.
#[test]
fn a_read_that_is_not_available_writes_nothing() {
    let wallet = sepolia();
    let open = wallet.propose();
    let files = |wallet: &Wallet| {
        ["multisigs.json", "multisig-intents.json"]
            .map(|name| std::fs::read(wallet.dir.path().join(name)).unwrap())
    };
    let before = files(&wallet);
    let read = MultisigAuthorityRead::new(wallet.network, wallet.address()).unwrap();
    let request = read.next_request().unwrap();
    read.accept_response(request.id, body(request.id, json!("0x0")))
        .unwrap();
    assert_eq!(
        read.status(),
        Some(MultisigAuthorityStatus::NetworkUnavailable)
    );
    let view = wallet.core.refresh_multisig(read, None).unwrap();
    assert_eq!(view.id, open.multisig_id);
    assert_eq!(files(&wallet), before);

    let elsewhere = MultisigAuthorityRead::new(NetworkId::Sepolia, "0x123".into()).unwrap();
    assert!(wallet.core.refresh_multisig(elsewhere, None).is_err());
}
