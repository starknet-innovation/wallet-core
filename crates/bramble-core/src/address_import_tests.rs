//! The owner proof against what the extension's own code produced
//! (`tests/fixtures/extension-address-import.jsonl`, `bun run mobile:parity`): `read` replays
//! `getAccountOwner`'s requests and its reading over the extension's scripted node, `sources`
//! which endpoints each source asks, `verdict` the refusal or owner a pair of readings decides
//! with the class its record keeps. The find and write flows are `tests/address_import_parity.rs`.
//!
//! One recorded spelling difference: starknet.js sends `starknet_chainId` and
//! `starknet_blockHashAndNumber` with no `params` (the fixture's `null`); the core sends `[]`, as
//! every other read here does. Both are the same JSON-RPC request.

use serde_json::{json, Value};
use wallet_core::accounts::owner_read::{OwnerRead, OwnerReading};
use wallet_core::Felt;

use super::*;
use crate::felt;
use crate::networks::{owner_sources, with_rpc_override, NetworkId};

fn block(name: &str) -> Vec<Value> {
    include_str!("../tests/fixtures/extension-address-import.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|row| row["block"] == name)
        .collect()
}

// Any spelling `BigInt` reads, as `sameFelt` compares.
fn lenient(value: &Value) -> Felt {
    let text = wallet_core::js::felt::canonical_felt(value.as_str().unwrap()).unwrap();
    wallet_core::felt::parse(&text).unwrap()
}

fn family(value: &Value) -> AccountFamily {
    match value.as_str().unwrap() {
        "argent" => AccountFamily::Argent,
        "braavos" => AccountFamily::Braavos,
        other => panic!("unknown family {other}"),
    }
}

/// An `AccountOwnerReading`; `"fails"` (an unreachable source) is `None`.
fn reading(value: &Value) -> Option<OwnerReading> {
    if value == "fails" {
        return None;
    }
    Some(match value["kind"].as_str().unwrap() {
        "not-deployed" => OwnerReading::NotDeployed,
        "bramble-account" => OwnerReading::BrambleAccount,
        "unsupported-class" => OwnerReading::UnsupportedClass,
        "non-stark-owner" => OwnerReading::NonStarkOwner {
            family: family(&value["family"]),
            owner_type: (!value["ownerType"].is_null()).then(|| lenient(&value["ownerType"])),
        },
        "owner" => OwnerReading::Owner {
            family: family(&value["family"]),
            class_hash: lenient(&value["classHash"]),
            owner: lenient(&value["ownerPublicKey"]),
        },
        other => panic!("unknown reading {other}"),
    })
}

#[test]
fn the_read_asks_what_the_extension_asks_and_reads_what_it_reads() {
    let rows = block("read");
    assert_eq!(rows.len(), 22);
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let address = wallet_core::felt::parse(row["address"].as_str().unwrap()).unwrap();
        let classes = owner_classes();
        let mut read = OwnerRead::new(
            NetworkId::Mainnet,
            address,
            classes,
            catalog().open_zeppelin_class,
        );
        for exchange in row["exchanges"].as_array().unwrap() {
            let request = read
                .next_request()
                .unwrap_or_else(|| panic!("{name}: stopped early"));
            assert!(
                request.optional,
                "{name}: a failed POST is unreadable, not fatal"
            );
            let sent: Value = serde_json::from_str(&request.body).unwrap();
            assert_eq!(sent["method"], exchange["method"], "{name}");
            let params = match &exchange["params"] {
                Value::Null => json!([]),
                params => params.clone(),
            };
            assert_eq!(sent["params"], params, "{name}");
            let mut reply = json!({"jsonrpc": "2.0", "id": request.id});
            for (key, value) in exchange["answer"].as_object().unwrap() {
                reply[key] = value.clone();
            }
            read.accept_response(request.id, &reply.to_string())
                .unwrap();
        }
        assert!(read.next_request().is_none(), "{name}: asked more");
        let expected = row.get("reading").and_then(reading);
        assert_eq!(read.outcome(), Some(expected.as_ref()), "{name}");
    }
}

#[test]
fn each_source_asks_the_extensions_endpoints() {
    let rows = block("sources");
    assert_eq!(rows.len(), 4);
    for row in rows {
        let network = match row["networkId"].as_str().unwrap() {
            "SN_MAIN" => NetworkId::Mainnet,
            _ => NetworkId::Sepolia,
        };
        let configured = with_rpc_override(network, row["rpcOverride"].as_str()).rpc_urls;
        let (primary, witness) = owner_sources(network, &configured).unwrap();
        assert_eq!(json!(primary), row["primary"]);
        assert_eq!(json!([witness]), row["witness"]);
    }
}

#[test]
fn a_pair_of_readings_decides_what_the_extension_decides() {
    let rows = block("verdict");
    assert_eq!(rows.len(), 18);
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let (primary, witness) = (reading(&row["primary"]), reading(&row["witness"]));
        match verdict(primary.as_ref(), witness.as_ref()) {
            Err(reason) => assert_eq!(json!(reason), row["refusal"], "{name}"),
            Ok(found) => {
                let expected = &row["found"];
                assert_eq!(found.family, family(&expected["family"]), "{name}");
                assert_eq!(
                    json!(felt::canonical(&found.class_hash)),
                    expected["classHash"]
                );
                assert_eq!(
                    json!(felt::canonical(&found.owner)),
                    expected["ownerPublicKey"]
                );
                let kept = record_class_hash(&found).unwrap();
                assert_eq!(
                    json!(felt::canonical(&kept)),
                    row["recordClassHash"],
                    "{name}"
                );
            }
        }
    }
}

#[test]
fn a_network_without_a_foundation_node_or_another_source_has_no_proof() {
    let witness = info_witness(NetworkId::Mainnet);
    assert_eq!(
        owner_sources(NetworkId::Mainnet, std::slice::from_ref(&witness)),
        None
    );
    assert_eq!(owner_sources(NetworkId::Mainnet, &[]), None);
}

fn info_witness(network: NetworkId) -> String {
    owner_sources(network, &with_rpc_override(network, None).rpc_urls)
        .unwrap()
        .1
}
