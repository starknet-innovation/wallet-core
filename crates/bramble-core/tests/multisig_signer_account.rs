//! `MultisigSignerAccountRead` (the extension's `getMultisigSignerAccount`) through the export,
//! with Bramble's OpenZeppelin and Argent classes from the account catalog. The node is scripted
//! in the extension's wire shape: Bramble records no exchanges for this read yet. The key is the
//! multisig fixture's signer 0; the wallet-core suite holds every refusal.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use bramble_core::catalogs::accounts::catalog;
use bramble_core::{AccountFamily, CoreError, MultisigSignerAccountRead, NetworkId};
use std::sync::Arc;

use serde_json::{json, Value};
use starknet_wallet_core::felt;

const ADDRESS: &str = "0x05e1f2e4";
const KEY: &str = "0x426212993d56613e1886a4cbc5b58810570023581c2aab0b423277776b79d2e";

fn reply(read: &MultisigSignerAccountRead, answer: Value) -> (Value, Result<(), CoreError>) {
    let request = read.next_request().unwrap();
    let mut body = json!({ "jsonrpc": "2.0", "id": request.id });
    body.as_object_mut()
        .unwrap()
        .extend(answer.as_object().unwrap().clone());
    let sent = serde_json::from_str(&request.body).unwrap();
    (sent, read.accept_response(request.id, body.to_string()))
}

fn ok(read: &MultisigSignerAccountRead, result: Value) -> Value {
    let (sent, outcome) = reply(read, json!({ "result": result }));
    outcome.unwrap();
    sent
}

fn at_class(class: &str) -> Arc<MultisigSignerAccountRead> {
    let read = MultisigSignerAccountRead::new(NetworkId::Sepolia, ADDRESS.into()).unwrap();
    ok(&read, json!("0x534e5f5345504f4c4941"));
    ok(&read, json!({ "block_hash": "0x7a1", "block_number": 9 }));
    let sent = ok(&read, json!(class));
    assert_eq!(sent["method"], "starknet_getClassHashAt");
    assert_eq!(sent["params"]["contract_address"], "0x5e1f2e4");
    read
}

#[test]
fn bramble_s_open_zeppelin_and_ready_accounts_give_their_signer_key() {
    let oz = at_class(&felt::canonical(&catalog().open_zeppelin_class));
    ok(&oz, json!([KEY]));
    let found = oz.signer_account().unwrap();
    assert_eq!(found.family, AccountFamily::OpenZeppelin);
    assert_eq!(
        (found.address.as_str(), found.public_key.as_str()),
        ("0x5e1f2e4", KEY)
    );

    // The class as the node spells it, padded: `sameFelt` compares values.
    let ready = at_class("0x036078334509b514626504edc9fb252328d1a240e4e948bef8d0c08dff45927f");
    ok(&ready, json!([KEY]));
    ok(&ready, json!(["0x0"]));
    assert_eq!(
        ready.signer_account().unwrap().family,
        AccountFamily::Argent
    );
    assert!(ready.finished() && ready.next_request().is_none());
}

#[test]
fn other_accounts_are_refused_with_the_extensions_sentences() {
    let braavos = at_class_refused(&felt::canonical(&catalog().braavos_deployment));
    assert!(
        braavos.contains("cannot provide a signer key automatically"),
        "{braavos}"
    );

    let read = MultisigSignerAccountRead::new(NetworkId::Sepolia, ADDRESS.into()).unwrap();
    ok(&read, json!("0x534e5f5345504f4c4941"));
    ok(&read, json!({ "block_hash": "0x7a1", "block_number": 9 }));
    let (_, outcome) = reply(
        &read,
        json!({ "error": { "code": 20, "message": "Contract not found" } }),
    );
    assert!(outcome
        .unwrap_err()
        .to_string()
        .contains("not deployed yet"));
    assert!(read.finished() && read.signer_account().is_none());

    assert!(matches!(
        MultisigSignerAccountRead::new(NetworkId::Sepolia, "0x0".into()),
        Err(CoreError::InvalidInput { reason }) if reason == "Invalid signer account address"
    ));
}

fn at_class_refused(class: &str) -> String {
    let read = MultisigSignerAccountRead::new(NetworkId::Sepolia, ADDRESS.into()).unwrap();
    ok(&read, json!("0x534e5f5345504f4c4941"));
    ok(&read, json!({ "block_hash": "0x7a1", "block_number": 9 }));
    let (_, outcome) = reply(&read, json!({ "result": class }));
    outcome.unwrap_err().to_string()
}
