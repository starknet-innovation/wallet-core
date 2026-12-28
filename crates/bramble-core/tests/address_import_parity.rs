//! Finding one of the wallet's own accounts by its pasted address (audit A15b) against what the
//! extension's own code produced (`fixtures/extension-address-import.jsonl`, its `find` block:
//! `wallet.findOwnAccountByAddress` over a vault holding OpenZeppelin 0, with the owner reader
//! answering each address's reading on both sources and the advisory probes stubbed). Here a
//! scripted node answers the same readings over JSON-RPC, so `AddressLookup` runs every round;
//! the advisory reads answer what the extension's stubs decided (a guardian and another
//! wallet's pool key for the one case that has them). The read, sources and verdict blocks are
//! replayed in `src/address_import_tests.rs`.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::common;

use std::sync::Arc;

use bramble_core::testing::ladder_public_key;
use bramble_core::{
    AddressLookup, CoreError, Ladder, NetworkId, RecoveryCandidate, RpcRequest, RpcResponse,
    WalletCore,
};
use common::{PASSWORD, PHRASE};
use serde_json::{json, Value};

const GET_OWNER: &str = "0x3ee0bfaf5b124501fef19bbd1312e71f6966d186c42eeb91d1bff729b91d1d4";
const GET_OWNER_TYPE: &str = "0xae4c53adcf230c976273bd2a636233f06e97b1d4a68208d3d10a80d2f8a0a4";
const GET_GUARDIAN: &str = "0x24fd89f2d8a7798e705aa5361f39154ca43e03721c05188285138f16018955d";
/// Live classes the extension's signer probes answer "release" for: "argent 0.3.1" (no signer
/// array) and "braavos 1.0.0" (not a Braavos signing class).
const RELEASES: [&str; 2] = [
    "0x029927c8af6bccf3f6fda035981e765a7bdbf18a2dc0d630494f8758aa908e2b",
    "0x03d16c7a9a60b0593bd202f660a28c5d76e0403601d9ccc7e4fa253b6a70c201",
];
const GET_SIGNERS: &str = "0x2b8faca80de28f81027b46c4f3cb534c44616e721ae9f1e96539c6b54a1d932";

pub(crate) fn finds() -> Vec<Value> {
    include_str!("fixtures/extension-address-import.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|row| row["block"] == "find")
        .collect()
}

/// The extension's base vault: the parity phrase with OpenZeppelin 0 restored on Mainnet.
pub(crate) fn base() -> (tempfile::TempDir, Arc<WalletCore>) {
    let (dir, _clock, core) = common::core();
    core.import_wallet(PASSWORD.into(), PHRASE.into()).unwrap();
    core.restore_recovered_accounts(NetworkId::Mainnet, vec![common::oz(0)])
        .unwrap();
    (dir, core)
}

/// One request's answer from a node holding `reading` at the pasted address, with the advisory
/// stubs' `guardian` and pool key.
pub(crate) fn answer(
    request: &RpcRequest,
    reading: &Value,
    guardian: bool,
    pool_key: &str,
) -> RpcResponse {
    let sent: Value = serde_json::from_str(&request.body).unwrap();
    let owner = reading["ownerPublicKey"].clone();
    let result = match sent["method"].as_str().unwrap() {
        "starknet_chainId" => json!({"result": "0x534e5f4d41494e"}),
        "starknet_blockHashAndNumber" => {
            json!({"result": {"block_hash": "0x4b1c", "block_number": 812345}})
        }
        "starknet_getClassHashAt" if reading["kind"] == "owner" => {
            json!({"result": reading["classHash"]})
        }
        "starknet_getClassHashAt" => {
            json!({"error": {"code": 20, "message": "Contract not found"}})
        }
        "starknet_call" => match sent["params"]["request"]["entry_point_selector"].as_str() {
            Some(GET_OWNER) => json!({"result": [owner]}),
            Some(GET_OWNER_TYPE) => json!({"result": ["0x0"]}),
            Some(GET_GUARDIAN) => json!({"result": [if guardian { "0x1" } else { "0x0" }]}),
            Some(GET_SIGNERS) => json!({"result": ["0x1", owner, "0x0", "0x0"]}),
            // The privacy pool's `get_public_key`; the Braavos deferred removal reads none.
            _ if sent["params"]["request"]["calldata"] != json!([]) => {
                json!({"result": [pool_key]})
            }
            _ => json!({"result": ["0x0"]}),
        },
        other => panic!("unexpected {other}"),
    };
    let mut body = json!({"jsonrpc": "2.0", "id": request.id});
    for (key, value) in result.as_object().unwrap() {
        body[key] = value.clone();
    }
    RpcResponse {
        id: request.id,
        body: body.to_string(),
    }
}

/// `BigInt(text)` in lower-case hex, so spellings of one address meet.
pub(crate) fn spelled(text: &str) -> String {
    let digits = text.to_lowercase();
    digits
        .trim_start_matches("0x")
        .trim_start_matches('0')
        .to_string()
}

/// Runs a lookup of `row` to its end. The extension's chain stub is keyed by the canonical
/// address, so a row spelling another case's address reads that case's reading.
fn look_up(core: &Arc<WalletCore>, row: &Value) -> Result<RecoveryCandidate, CoreError> {
    let address = row["address"].as_str().unwrap().to_string();
    let lookup = AddressLookup::new(core.clone(), NetworkId::Mainnet, address.clone())?;
    let reading = finds()
        .into_iter()
        .find(|other| {
            other["reading"]["kind"] == "owner"
                && spelled(other["address"].as_str().unwrap()) == spelled(&address)
        })
        .map_or_else(|| row["reading"].clone(), |other| other["reading"].clone());
    let reading = &reading;
    let candidate = &row["answer"]["candidate"];
    let guardian = candidate["restriction"] == "guardian";
    let pool_key = if candidate["privacyPool"] == "other-wallet" {
        "0x123"
    } else {
        "0x0"
    };
    drive(&lookup, reading, reading, guardian, pool_key)
}

/// Runs `lookup` to its end over a node holding `primary` for the configured endpoints and
/// `witness` for the Foundation-direct node (`"fails"`: its POSTs fail, so no reply).
pub(crate) fn drive(
    lookup: &AddressLookup,
    primary: &Value,
    witness: &Value,
    guardian: bool,
    pool_key: &str,
) -> Result<RecoveryCandidate, CoreError> {
    for _ in 0..8 {
        let requests = lookup.requests();
        let reply = |sent: &[RpcRequest], reading: &Value| {
            if reading == "fails" {
                return Vec::new();
            }
            sent.iter()
                .map(|request| answer(request, reading, guardian, pool_key))
                .collect::<Vec<_>>()
        };
        let (primary, witness) = (
            reply(&requests.primary, primary),
            reply(&requests.witness, witness),
        );
        if let Some(found) = lookup.submit(primary, witness)? {
            return Ok(found);
        }
    }
    panic!("the lookup did not end");
}

/// The coordinate an extension record names: Braavos walks the address axis.
fn coordinate(account: &Value) -> (Ladder, u32) {
    let derivation = &account["derivation"];
    let at = |key: &str| derivation[key].as_u64().unwrap() as u32;
    match (
        account["accountContractType"].as_str(),
        derivation["kind"].as_str(),
    ) {
        (_, Some("argentx-bip44")) => (Ladder::ArgentX, at("addressIndex")),
        (Some("braavos"), _) => (Ladder::Address, at("addressIndex")),
        _ => (Ladder::Account, at("accountIndex")),
    }
}

#[test]
fn a_pasted_address_finds_what_the_extension_finds() {
    let rows = finds();
    assert_eq!(rows.len(), 12);
    let (_dir, core) = base();
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let outcome = look_up(&core, &row);
        let Some(expected) = row["answer"]["candidate"].as_object() else {
            let reason = match outcome {
                Err(CoreError::InvalidInput { reason }) => reason,
                other => panic!("{name}: {other:?}"),
            };
            assert_eq!(json!(reason), row["answer"]["error"], "{name}");
            continue;
        };
        let found = outcome.unwrap_or_else(|error| panic!("{name}: {error:?}"));
        let account = &expected["account"];
        assert_eq!(json!(found.address), account["address"], "{name}");
        assert_eq!(json!(found.class_hash), account["classHash"], "{name}");
        let (ladder, index) = coordinate(account);
        assert_eq!(
            (found.ladder, found.account_index),
            (ladder, index),
            "{name}"
        );
        assert_eq!(
            json!(ladder_public_key(PHRASE, ladder, index).unwrap()),
            account["publicKeyX"],
            "{name}: the owner key is the phrase's at that coordinate"
        );
        assert!(
            found.by_address && found.deployed && !found.funded,
            "{name}"
        );
        assert!(
            found.key.ends_with(&format!(":{}", found.address)),
            "{name}"
        );
        assert_eq!(json!(found.title), row["row"]["title"], "{name}");
        // The fixture's signer probe is a stub answering no verdict; the extension's own
        // (`argentSigningRestriction`, `braavosSigningRestriction`) answers "release" for a class
        // this wallet does not sign for without reading anything, as the core does.
        let hint = row["row"]["hint"].as_str().unwrap();
        let release = RELEASES.contains(&row["reading"]["classHash"].as_str().unwrap_or(""));
        let hint = if release {
            format!("{hint} · unsupported release · view only")
        } else {
            hint.to_string()
        };
        assert_eq!(found.hint, hint, "{name}");
        assert_eq!(
            found.note.is_some(),
            expected.get("privacyPool") == Some(&json!("other-wallet")),
            "{name}"
        );
        assert!(found.selectable && !found.already_added, "{name}");
    }
}

#[test]
fn an_unreachable_source_is_unavailable_and_a_lock_ends_the_lookup() {
    let (_dir, core) = base();
    let row = &finds()[0];
    let address = row["address"].as_str().unwrap().to_string();
    let lookup = AddressLookup::new(core.clone(), NetworkId::Mainnet, address.clone()).unwrap();
    let requests = lookup.requests();
    let primary = requests
        .primary
        .iter()
        .map(|request| answer(request, &row["reading"], false, "0x0"))
        .collect();
    // The witness's POST failed: no reply for it.
    let error = lookup.submit(primary, Vec::new()).unwrap_err();
    assert!(
        matches!(&error, CoreError::InvalidInput { reason } if reason == "account lookup unavailable"),
        "{error:?}"
    );

    let lookup = AddressLookup::new(core.clone(), NetworkId::Mainnet, address.clone()).unwrap();
    core.lock();
    let locked = lookup.submit(Vec::new(), Vec::new()).unwrap_err();
    assert!(matches!(locked, CoreError::Locked), "{locked:?}");
    let refused = AddressLookup::new(core, NetworkId::Mainnet, address).err();
    assert!(matches!(refused, Some(CoreError::Locked)), "{refused:?}");
}
