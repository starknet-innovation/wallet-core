//! `extension-multisig-refresh.jsonl`'s `recover` block (audit A20): the extension's own
//! `wallet.refreshMultisig` over a seeded registry, replayed through `WalletCore`. Each case's
//! intents are stored as the extension stored them, a `multisig_refresh_read` is answered with
//! the replies the extension's node gave for the same hashes, and `refresh_multisig` takes it;
//! the intents and activity rows after must be the extension's.
//!
//! The extension reads the nonce only for a rejected hash (`markRejected`); the core reads it
//! with the authority, so every case answers it with the case's nonce. A failed fetch cools the
//! extension's endpoint down, and its later lookups in the same refresh fail without a request;
//! here the host reports each one failed, which the core treats the same.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::multisig_support::fixture;
use crate::multisig_tx_support::*;

use bramble_core::{CoreError, MultisigAuthorityStatus, MultisigStateRead};
use serde_json::{json, Value};
use std::sync::Arc;

fn lines() -> Vec<Value> {
    let path = format!(
        "{}/tests/fixtures/extension-multisig-refresh.jsonl",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn sepolia() -> Wallet {
    wallet(&fixture()["networks"][0])
}

fn seed(wallet: &Wallet, intents: &Value) {
    let file = json!({"version": 1, "intents": intents});
    std::fs::write(
        wallet.dir.path().join("multisig-intents.json"),
        file.to_string(),
    )
    .unwrap();
}

/// `multisig_refresh_read` driven to its end: the fixture's authority, then `nonce`, then each
/// status lookup answered with the extension's reply for that hash in `requests`; a hash the
/// extension asked nothing about (its endpoint cooling down) or whose fetch failed is a failed
/// request here. Returns the read and the hashes it asked about.
fn refresh_read(
    wallet: &Wallet,
    nonce: &str,
    requests: &[Value],
) -> (Arc<MultisigStateRead>, Vec<String>) {
    let read = wallet
        .core
        .multisig_refresh_read(wallet.multisig_id(), NOW_MS)
        .unwrap();
    let mut replies = wallet.authority_replies(wallet.threshold(), &wallet.guids());
    replies.push(json!(nonce));
    for result in replies {
        let request = read.next_request().unwrap();
        read.accept_response(request.id, body(request.id, result))
            .unwrap();
    }
    let mut asked = Vec::new();
    while let Some(request) = read.next_request() {
        let sent: Value = serde_json::from_str(&request.body).unwrap();
        assert_eq!(sent["method"], "starknet_getTransactionStatus");
        let hash = sent["params"]["transaction_hash"]
            .as_str()
            .unwrap()
            .to_string();
        let reply = requests
            .iter()
            .find(|exchange| {
                exchange["method"] == "starknet_getTransactionStatus"
                    && exchange["params"]["transaction_hash"] == hash.as_str()
            })
            .map(|exchange| &exchange["reply"]);
        match reply {
            Some(Value::Object(reply)) => {
                let mut reply = Value::Object(reply.clone());
                reply["jsonrpc"] = json!("2.0");
                reply["id"] = json!(request.id);
                read.accept_response(request.id, reply.to_string()).unwrap();
            }
            _ => read.transport_failed(request.id),
        }
        asked.push(hash);
    }
    assert_eq!(read.status(), Some(MultisigAuthorityStatus::Available));
    (read, asked)
}

fn stored_intents(wallet: &Wallet) -> Vec<Value> {
    let text = std::fs::read_to_string(wallet.dir.path().join("multisig-intents.json")).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    let mut intents = file["intents"].as_array().unwrap().clone();
    intents.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    intents
}

/// The multisig's activity rows, each reduced to the fields the extension's journal writes.
fn rows(wallet: &Wallet, keys: &[&str]) -> Vec<Value> {
    let Ok(text) = std::fs::read_to_string(wallet.dir.path().join("activity.v1.json")) else {
        return Vec::new();
    };
    let file: Value = serde_json::from_str(&text).unwrap();
    let mut found = Vec::new();
    collect_rows(&file, wallet.multisig_id().as_str(), &mut found);
    found
        .into_iter()
        .map(|row| {
            Value::Object(
                keys.iter()
                    .filter_map(|key| row.get(*key).map(|value| (key.to_string(), value.clone())))
                    .collect(),
            )
        })
        .collect()
}

fn collect_rows(value: &Value, account_id: &str, found: &mut Vec<Value>) {
    match value {
        Value::Object(map) if map.get("accountId") == Some(&json!(account_id)) => {
            found.push(value.clone())
        }
        Value::Object(map) => map
            .values()
            .for_each(|v| collect_rows(v, account_id, found)),
        Value::Array(items) => items
            .iter()
            .for_each(|v| collect_rows(v, account_id, found)),
        _ => {}
    }
}

#[test]
fn a_refresh_settles_stale_signed_intents_as_the_extension_does() {
    let lines = lines();
    let setup = lines.iter().find(|line| line["block"] == "setup").unwrap();
    let cases: Vec<&Value> = lines
        .iter()
        .filter(|line| line["block"] == "recover")
        .collect();
    assert_eq!(cases.len(), 10);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let wallet = sepolia();
        assert_eq!(
            wallet.multisig_id(),
            setup["record"]["id"].as_str().unwrap()
        );
        seed(&wallet, &case["seeded"]);
        let nonce = case["nonce"].as_str().unwrap();
        for refresh in case["refreshes"].as_array().unwrap() {
            let requests = refresh["requests"].as_array().unwrap();
            let (read, asked) = refresh_read(&wallet, nonce, requests);
            let extension_asked: Vec<&str> = requests
                .iter()
                .filter(|exchange| exchange["method"] == "starknet_getTransactionStatus")
                .filter_map(|exchange| exchange["params"]["transaction_hash"].as_str())
                .collect();
            // The cooled-down endpoint sends fewer requests; the hashes it did send lead ours.
            assert!(
                asked.iter().zip(&extension_asked).all(|(a, b)| a == b)
                    && asked.len() >= extension_asked.len(),
                "{name}: asked {asked:?}, the extension {extension_asked:?}"
            );
            assert_eq!(refresh["ok"], true, "{name}");
            wallet
                .core
                .refresh_multisig(wallet.current_authority(), None, Some(read))
                .unwrap();
            let mut expected = refresh["intentsAfter"].as_array().unwrap().clone();
            expected.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
            assert_eq!(stored_intents(&wallet), expected, "{name}: intents");
            let expected_rows = refresh["activityAfter"].as_array().unwrap();
            let keys: Vec<&str> = expected_rows
                .first()
                .map(|row| {
                    row.as_object()
                        .unwrap()
                        .keys()
                        .map(String::as_str)
                        .collect()
                })
                .unwrap_or_default();
            let mut ours = rows(&wallet, &keys);
            let mut theirs = expected_rows.clone();
            ours.sort_by(|a, b| a["hash"].as_str().cmp(&b["hash"].as_str()));
            theirs.sort_by(|a, b| a["hash"].as_str().cmp(&b["hash"].as_str()));
            assert_eq!(ours, theirs, "{name}: activity");
        }
    }
}

/// A refresh's read is no sign's or submit's: it was made for no intent.
#[test]
fn a_refresh_read_cannot_sign() {
    let wallet = sepolia();
    let intent = wallet.propose();
    let (read, _) = refresh_read(&wallet, &intent.nonce, &[]);
    let refused = wallet
        .core
        .sign_multisig_intent(intent.id.clone(), wallet.signer_id(0), read)
        .unwrap_err();
    assert!(
        matches!(refused, CoreError::InvalidInput { .. }),
        "{refused:?}"
    );
}

/// An intent's read is no refresh's, and a refresh's read of another multisig is refused.
#[test]
fn a_refresh_takes_only_its_own_read() {
    let wallet = sepolia();
    let intent = wallet.propose();
    let intent_read = wallet.current_state(&intent);
    assert!(wallet
        .core
        .refresh_multisig(wallet.current_authority(), None, Some(intent_read))
        .is_err());
    let mainnet = crate::multisig_tx_support::wallet(&fixture()["networks"][1]);
    let (other, _) = refresh_read(&mainnet, "0x0", &[]);
    assert!(wallet
        .core
        .refresh_multisig(wallet.current_authority(), None, Some(other))
        .is_err());
}
