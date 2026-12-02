//! A Braavos account's key is a multisig signer like any other, as the extension offers it
//! (`signerKeySources` and the deployment-signer list in `multisig-deploy-view.ts` take every
//! local account; only the funding list leaves Braavos out). Braavos account 0 holds the same key
//! as OpenZeppelin account 0, a fixture signer that neither deploys nor co-signs in the recording,
//! so the recorded exchanges are replayed with that signer's signature in place of the recorded
//! deployer's.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::common;
use crate::multisig_support;
use crate::multisig_tx_support;

use bramble_core::{
    account_classes, AccountFamily, ArgentMultisigConfig, IntentState, SendStep, StepReply,
};
use common::{oz, selection};
use multisig_support::{fixture, signer};
use multisig_tx_support::*;
use serde_json::{json, Value};
use starknet_wallet_core::sign_stark_hash;

fn strings(value: &Value) -> Vec<String> {
    serde_json::from_value(value.clone()).unwrap()
}

/// The fixture wallet, plus Braavos account 0 (signer 0's key), which saves the setup.
fn braavos_deployer() -> (Wallet, String) {
    let net = fixture()["networks"][0].clone();
    let deploy = &net["deploy"];
    let braavos_class = account_classes()
        .into_iter()
        .find(|class| class.label == "braavos 1.0.0")
        .unwrap()
        .class_hash;
    let (dir, clock, core) = common::core();
    let phrase = fixture()["mnemonic"].as_str().unwrap().to_string();
    core.import_wallet(common::PASSWORD.into(), phrase).unwrap();
    let network = network_of(&net);
    let restored = core
        .restore_recovered_accounts(
            network,
            vec![
                oz(0),
                oz(1),
                oz(2),
                oz(3),
                selection(AccountFamily::Braavos, 0, Some(&braavos_class)),
            ],
        )
        .unwrap();
    let braavos = restored[4].clone();
    assert_eq!(braavos.family, AccountFamily::Braavos);
    assert_eq!(braavos.public_key, signer(0).1);
    let input = &deploy["input"];
    let saved = core
        .save_multisig_setup(
            network,
            None,
            ArgentMultisigConfig {
                threshold: input["threshold"].as_u64().unwrap() as u32,
                signer_public_keys: strings(&input["signerPublicKeys"]),
            },
            input["salt"].as_str().unwrap().into(),
            braavos.id.clone(),
        )
        .unwrap();
    assert_eq!(saved.id, net["account"]["id"].as_str().unwrap());
    assert!(
        saved.local_signer_account_ids.contains(&braavos.id),
        "{:?}",
        saved.local_signer_account_ids
    );
    let wallet = Wallet {
        dir,
        clock,
        core,
        network,
        net,
    };
    (wallet, braavos.id)
}

/// `exchanges` with signer 0's signature over the recorded hash (which does not cover the
/// signature) in the write; the estimate's query signature names the constructor's first key
/// whoever deploys.
fn signed_by_zero(exchanges: Vec<Value>, hash: &str) -> Vec<Value> {
    let (key, public_key) = signer(0);
    let signed = sign_stark_hash(&key, hash).unwrap();
    exchanges
        .into_iter()
        .map(|mut exchange| {
            if exchange["method"] == "starknet_addDeployAccountTransaction" {
                let signature = &mut exchange["params"]["deploy_account_transaction"]["signature"];
                signature[2] = json!(public_key);
                signature[3] = json!(signed.r);
                signature[4] = json!(signed.s);
            }
            exchange
        })
        .collect()
}

#[test]
fn a_braavos_account_deploys_the_multisig() {
    let (wallet, braavos) = braavos_deployer();
    let deploy = &wallet.net["deploy"];
    let hash = deploy["transactionHash"].as_str().unwrap();
    let plan = wallet
        .core
        .clone()
        .prepare_multisig_deployment(wallet.multisig_id(), braavos.clone())
        .unwrap();
    let step = plan.advance(StepReply::Start).unwrap();
    let step = drive_deployment(&plan, step, &phase(&deploy["review"]));
    assert_eq!(step, SendStep::Review);
    let step = plan.advance(StepReply::Confirm).unwrap();
    let submit = signed_by_zero(phase(&deploy["submit"]), hash);
    let step = drive_deployment(&plan, step, &submit);
    assert_eq!(step, SendStep::Broadcast { hash: hash.into() });
    assert_eq!(wallet.core.activity(braavos).unwrap()[0].hash, hash);
}

#[test]
fn a_braavos_account_cosigns_an_intent() {
    let (wallet, braavos) = braavos_deployer();
    let first = wallet.net["proposal"]["cosignerAccountIndexes"][0]
        .as_u64()
        .unwrap();
    let intent = wallet.sign(&wallet.propose(), first);
    let ready = wallet
        .core
        .sign_multisig_intent(intent.id.clone(), braavos, wallet.current_state(&intent))
        .unwrap();
    assert_eq!(ready.state, IntentState::Ready);
    assert!(ready.signed_public_keys.contains(&signer(0).1));
}
