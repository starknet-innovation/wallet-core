//! The wallet gateway's coded refusal of a multisig submission (audit A3), through `WalletCore` on
//! the Sepolia fixture multisig. As the extension's `submitIntent` does for an
//! `RpcGatewayRefusalError`: nothing is filed, the intent is left as it was, and the submit claim
//! is released so it can be sent again. The same answer from another host stays unknown.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::multisig_support;
use crate::multisig_tx_support;

use bramble_core::{IntentState, MultisigIntent, MultisigTxFailure, MultisigTxStep, StepReply};
use multisig_support::{fixture, rpc_reply};
use multisig_tx_support::*;

const GATEWAY: &str = "https://wallet.nodes.starknet.org/rpc/sepolia/v0_10";

/// Submits `ready`, proves the chain, and answers the write with `status` and `body` from `url`.
fn answer_write(wallet: &Wallet, ready: &MultisigIntent, status: u16, url: &str) -> MultisigTxStep {
    let submission = wallet
        .core
        .clone()
        .submit_multisig_intent(ready.id.clone(), wallet.current_state(ready))
        .unwrap();
    let exchanges = phase(&wallet.net["proposal"]["submit"]);
    let MultisigTxStep::Rpc { id, .. } = submission.advance(StepReply::Start).unwrap() else {
        panic!("expected the chain read")
    };
    let step = submission
        .advance(rpc_reply(id, &exchanges[0]["reply"]))
        .unwrap();
    let MultisigTxStep::Rpc { id, is_write, .. } = step else {
        panic!("{step:?}")
    };
    assert!(is_write);
    submission
        .advance(StepReply::Rpc {
            id,
            body: r#"{"error":"screening_denied"}"#.into(),
            now_ms: NOW_MS,
            status: Some(status),
            url: Some(url.into()),
        })
        .unwrap()
}

fn filed(wallet: &Wallet, hash: &str) -> bool {
    std::fs::read_to_string(wallet.dir.path().join("activity.v1.json"))
        .is_ok_and(|text| text.contains(hash))
}

#[test]
fn a_gateway_refused_submission_files_nothing_and_can_be_sent_again() {
    let wallet = wallet(&fixture()["networks"][0]);
    let ready = wallet.ready();
    assert_eq!(
        answer_write(&wallet, &ready, 403, GATEWAY),
        MultisigTxStep::GatewayRefused {
            code: "screening_denied".into()
        }
    );
    assert!(!filed(&wallet, &ready.transaction_hash));
    let intents = wallet.core.multisig_intents(wallet.multisig_id()).unwrap();
    let stored = intents.iter().find(|intent| intent.id == ready.id).unwrap();
    assert_eq!(stored.state, IntentState::Ready);
    // The claim is released: the same intent may be submitted again.
    assert!(wallet
        .core
        .clone()
        .submit_multisig_intent(ready.id.clone(), wallet.current_state(&ready))
        .is_ok());
}

#[test]
fn the_same_answer_from_another_host_stays_unknown() {
    let wallet = wallet(&fixture()["networks"][0]);
    let ready = wallet.ready();
    assert_eq!(
        answer_write(&wallet, &ready, 403, "https://rpc.example/key"),
        MultisigTxStep::Failed {
            failure: MultisigTxFailure::SubmissionIndeterminate
        }
    );
    // Filed under the hash it would carry, as any write whose outcome is unknown.
    assert!(filed(&wallet, &ready.transaction_hash));
}

/// The frozen hash was sent once with its outcome unknown: a refused resend proves nothing about
/// that copy.
#[test]
fn a_gateway_refused_resend_of_a_filed_submission_stays_unknown() {
    let wallet = wallet(&fixture()["networks"][0]);
    let ready = wallet.ready();
    let unknown = MultisigTxStep::Failed {
        failure: MultisigTxFailure::SubmissionIndeterminate,
    };
    let lost = answer_write(&wallet, &ready, 403, "https://rpc.example/key");
    assert_eq!(lost, unknown);
    assert_eq!(answer_write(&wallet, &ready, 403, GATEWAY), unknown);
    assert!(filed(&wallet, &ready.transaction_hash));
}
