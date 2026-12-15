//! `extension-multisig-refresh.jsonl`'s `signers` block (audit A8): the extension's own
//! `getArgentMultisigSignerPublicKeys` against a canned node, replayed through
//! `MultisigSignerRead`. Each case's authority read returns the fixture's GUIDs in its order; the
//! read must then send the extension's requests in order, and end with its keys and unsupported
//! signers, or with nothing found where the extension refused.
//!
//! Two departures, both the core's by design. The core asks `starknet_chainId` first (the host
//! picks the endpoint, so the read checks the chain itself); it is answered with the network's id
//! and is not in the fixture. A refusal ends the read with nothing found and no message, as
//! `discoverArgentSigners` treats the extension's throw; so each `error` is mapped to "over,
//! not completed, nothing found", after exactly the extension's requests.
//!
//! The keys never leave `MultisigSignerRead`, so the same replies drive `wallet-core`'s
//! `SignerLinkedRead`, the mechanism it wraps, in lockstep; both must send the same bodies.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use bramble_core::catalogs::multisig::argent_multisig_class;
use bramble_core::{
    MultisigAuthorityRead, MultisigAuthorityStatus, MultisigSignerRead, NetworkId,
    UnsupportedSigner, UnsupportedSignerKind,
};
use serde_json::{json, Value};
use starknet_wallet_core::accounts::multisig_signers::{SignerDiscovery, SignerLinkedRead};
use starknet_wallet_core::felt;
use std::sync::Arc;

/// The refusal messages the generator records; each ends the core's read with nothing found.
const REFUSALS: [&str; 3] = [
    "Invalid Argent multisig signer event",
    "Conflicting Argent multisig signer events",
    "Account is not the pinned Argent Multisig 0.2 class",
];

fn cases() -> Vec<Value> {
    let path = format!(
        "{}/tests/fixtures/extension-multisig-refresh.jsonl",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|line| line["block"] == "signers")
        .collect()
}

fn reply(id: u64, result: Value) -> String {
    json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string()
}

fn chain_id() -> Value {
    json!(felt::canonical(&NetworkId::Sepolia.chain_id()))
}

/// An `Available` authority read of `address` returning `guids` in the node's order.
fn authority(address: &str, class_hash: &str, guids: &[Value]) -> Arc<MultisigAuthorityRead> {
    let read = MultisigAuthorityRead::new(NetworkId::Sepolia, address.into()).unwrap();
    let mut signers = vec![json!(format!("0x{:x}", guids.len()))];
    signers.extend(guids.iter().cloned());
    for result in [
        chain_id(),
        json!({"block_hash": "0x1", "block_number": 1}),
        json!(class_hash),
        json!(["0x1"]),
        Value::Array(signers),
    ] {
        let request = read.next_request().unwrap();
        read.accept_response(request.id, reply(request.id, result))
            .unwrap();
    }
    assert_eq!(read.status(), Some(MultisigAuthorityStatus::Available));
    read
}

/// JSON-RPC's empty params: `[]`, `{}` and an absent member all send no argument.
fn params(value: &Value) -> Value {
    match value {
        Value::Null => json!({}),
        Value::Array(items) if items.is_empty() => json!({}),
        other => other.clone(),
    }
}

fn kind(name: &str) -> UnsupportedSignerKind {
    match name {
        "secp256k1" => UnsupportedSignerKind::Secp256k1,
        "secp256r1" => UnsupportedSignerKind::Secp256r1,
        "eip191" => UnsupportedSignerKind::Eip191,
        "webauthn" => UnsupportedSignerKind::Webauthn,
        other => panic!("unknown signer kind {other}"),
    }
}

#[test]
fn the_signer_linked_read_is_the_extensions() {
    let cases = cases();
    assert_eq!(cases.len(), 6);
    let class = argent_multisig_class();
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let address = case["address"].as_str().unwrap();
        let guids = case["signerGuids"].as_array().unwrap();
        let read = MultisigSignerRead::new(authority(address, class.class_hash(), guids)).unwrap();
        let parsed: Vec<_> = guids
            .iter()
            .map(|g| felt::parse(g.as_str().unwrap()).unwrap())
            .collect();
        let mut mechanism =
            SignerLinkedRead::new(NetworkId::Sepolia, address, &parsed, class).unwrap();

        // The core's own chain check, ahead of the extension's requests.
        let first = read.next_request().unwrap();
        let sent: Value = serde_json::from_str(&first.body).unwrap();
        assert_eq!(sent["method"], "starknet_chainId", "{name}");
        assert_eq!(mechanism.next_request().unwrap().body, first.body, "{name}");
        read.accept_response(first.id, reply(first.id, chain_id()))
            .unwrap();
        mechanism
            .accept_response(first.id, &reply(first.id, chain_id()))
            .unwrap();

        for (index, exchange) in case["requests"].as_array().unwrap().iter().enumerate() {
            let request = read
                .next_request()
                .unwrap_or_else(|| panic!("{name}: ended before request {index}"));
            assert_eq!(
                mechanism.next_request().unwrap().body,
                request.body,
                "{name}"
            );
            let sent: Value = serde_json::from_str(&request.body).unwrap();
            assert_eq!(
                sent["method"], exchange["method"],
                "{name}: request {index}"
            );
            assert_eq!(
                params(&sent["params"]),
                params(&exchange["params"]),
                "{name}: request {index}"
            );
            let mut body = exchange["reply"].clone();
            body["jsonrpc"] = json!("2.0");
            body["id"] = json!(request.id);
            read.accept_response(request.id, body.to_string()).unwrap();
            mechanism
                .accept_response(request.id, &body.to_string())
                .unwrap();
        }
        assert!(read.next_request().is_none(), "{name}: asked more");
        assert!(mechanism.next_request().is_none(), "{name}: asked more");

        let discovery = mechanism.discovery().unwrap();
        if let Some(error) = case["error"].as_str() {
            assert!(
                REFUSALS.contains(&error),
                "{name}: unmapped refusal {error}"
            );
            assert!(!mechanism.completed(), "{name}");
            assert_eq!(discovery, SignerDiscovery::default(), "{name}");
            assert_eq!(read.unsupported_signers(), Some(Vec::new()), "{name}");
            continue;
        }
        let result = &case["result"];
        assert!(mechanism.completed(), "{name}");
        let keys: Vec<String> = result["signerPublicKeys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| key.as_str().unwrap().to_string())
            .collect();
        assert_eq!(discovery.signer_public_keys, keys, "{name}: keys");
        let unsupported: Vec<UnsupportedSigner> = result["unsupportedSigners"]
            .as_array()
            .unwrap()
            .iter()
            .map(|signer| UnsupportedSigner {
                guid: signer["guid"].as_str().unwrap().to_string(),
                kind: kind(signer["type"].as_str().unwrap()),
            })
            .collect();
        assert_eq!(
            read.unsupported_signers(),
            Some(unsupported.clone()),
            "{name}"
        );
        assert_eq!(discovery.unsupported_signers, unsupported, "{name}");
    }
}
