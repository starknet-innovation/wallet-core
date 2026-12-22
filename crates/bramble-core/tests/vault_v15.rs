//! P7 at the extension's schema 15 (Bramble #1143, issue 1140): v14 and the optional `pqSigners`
//! and `pqPending` maps. No mobile-sealed v15 vault exists, so the vaults are built in test code
//! over G4's payload (`vault_v13_support`); the cases are `isVaultV15`'s, `validPqState`'s,
//! `isPqSignerRef`'s and `isPqPendingActivation`'s rules, one refusal per guard. The signer built
//! here is not one the phrase derives, so every account its maps name is kept; an operated
//! protected account is `pq_wallet.rs`'s, and the extension's own v15 vault holds both kinds.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::common;
use crate::vault_migration::{fixture, unsealed};
use crate::vault_v13_support as support;

use std::sync::Arc;

use bramble_core::testing::{open_vault, seal_container_vault};
use bramble_core::{CoreError, UnusableReason, WalletCore};
use common::{core, PASSWORD};
use serde_json::{json, Value};
use support::{full, g4, kept_ids, opens, round_trip, text};

/// A Falcon-512 key's 29 canonical felts.
fn falcon_key() -> Value {
    (1..=29).map(|n| Value::from(format!("0x{n:x}"))).collect()
}

/// G4's record `index`'s id.
fn id(index: usize) -> String {
    text(&g4()["accounts"][index]["id"])
}

/// `full()` at 15: G4's OpenZeppelin account 0 protected (SLH-DSA, hybrid, upgraded) and its
/// OpenZeppelin account 1 turning protection on (Falcon, PQ-only).
fn protected() -> Value {
    let mut payload = full();
    payload["schemaVersion"] = 15.into();
    payload["pqSigners"] = json!({
        id(0): { "mode": 1, "origin": "upgraded", "publicKey": ["0x1", "0x2"], "scheme": 1 },
    });
    payload["pqPending"] = json!({
        id(3): {
            "mode": 2, "publicKey": falcon_key(), "scheme": 2, "since": 1765400000000_u64,
            "transactionHash": "0x4704153c4126867cc277a4605af420952174128c05b040e9a4b47a7751c4a89",
        },
    });
    payload
}

fn unlocked(version: u32, payload: &Value) -> (tempfile::TempDir, Arc<WalletCore>) {
    let (dir, _clock, core) = core();
    let path = dir.path().to_string_lossy().to_string();
    seal_container_vault(&path, PASSWORD, version, &payload.to_string()).unwrap();
    core.unlock(PASSWORD.into()).unwrap();
    (dir, core)
}

fn on_disk(dir: &tempfile::TempDir) -> Value {
    serde_json::from_str(&open_vault(&dir.path().to_string_lossy(), PASSWORD).unwrap()).unwrap()
}

#[test]
fn a_v15_vault_opens_and_writes_back_unchanged() {
    let mut bare = full();
    bare["schemaVersion"] = 15.into();
    let mut empty = bare.clone();
    empty["pqSigners"] = json!({});
    empty["pqPending"] = json!({});
    let mut with_provenance = protected();
    with_provenance["accountProvenance"] = json!({ id(0): "created" });
    for payload in [bare, empty, protected(), with_provenance] {
        assert_eq!(round_trip(&payload).unwrap(), payload);
    }
}

/// An account either map names, with no signer mobile signs, is kept: listed as quantum
/// protected, never listed as an account, selected or signed for. A write stays at 15 and puts
/// both maps back.
#[test]
fn a_protected_account_is_kept_and_the_vault_stays_at_15() {
    let payload = protected();
    let (dir, core) = unlocked(15, &payload);
    let listed: Vec<String> = core
        .all_account_records()
        .unwrap()
        .into_iter()
        .map(|record| record.id)
        .collect();
    for protected in [id(0), id(3)] {
        assert!(!listed.contains(&protected), "{protected}");
        assert!(core.select_account(protected.clone()).is_err());
        assert!(matches!(
            core.sign_hash_for_account(protected.clone(), "0x1".into()),
            Err(CoreError::InvalidInput { .. })
        ));
    }
    let unusable = core.unusable_accounts().unwrap();
    let reason = |wanted: &str| unusable.iter().find(|a| a.id == wanted).unwrap().reason;
    assert_eq!(reason(&id(0)), UnusableReason::QuantumProtected);
    assert_eq!(reason(&id(3)), UnusableReason::QuantumProtected);
    assert_eq!(
        reason(&kept_ids(&payload).seeded),
        UnusableReason::ImportedPhrase
    );
    // A write (a selection) keeps the schema and the maps.
    core.select_account(id(5)).unwrap();
    let mut expected = payload;
    expected["activeAccountId"] = id(5).into();
    assert_eq!(on_disk(&dir), expected);
}

/// `vault-v15-pq.json`: the extension's own service wrote an upgraded and a created SLH-DSA signer
/// and a pending turn-on. It opens and stays at 15 (unlock rewrites nothing). Both signers are the
/// phrase's, so their accounts are operated beside the unprotected active one; the pending one is
/// kept as quantum protected.
#[test]
fn the_extensions_protected_vault_operates_its_signers_and_keeps_the_pending_one() {
    let payload = unsealed(&fixture("vault-v15-pq.json"));
    assert_eq!(payload["schemaVersion"], 15);
    let keys =
        |map: &str| -> Vec<String> { payload[map].as_object().unwrap().keys().cloned().collect() };
    let (signers, pending) = (keys("pqSigners"), keys("pqPending"));
    assert_eq!((signers.len(), pending.len()), (2, 1));
    let (dir, core) = unlocked(15, &payload);
    assert_eq!(on_disk(&dir), payload);
    let mut listed: Vec<String> = core
        .all_account_records()
        .unwrap()
        .into_iter()
        .map(|record| record.id)
        .collect();
    listed.sort();
    let mut operated = [signers.clone(), vec![text(&payload["activeAccountId"])]].concat();
    operated.sort();
    assert_eq!(listed, operated);
    let unusable = core.unusable_accounts().unwrap();
    assert_eq!(unusable.len(), 1);
    assert_eq!(unusable[0].id, pending[0]);
    assert_eq!(unusable[0].reason, UnusableReason::QuantumProtected);
    // A kept record is no account to the core: selecting it is refused as unknown, not as a
    // storage failure (there is no protected-specific error).
    assert!(matches!(
        core.select_account(pending[0].clone()),
        Err(CoreError::InvalidInput { reason }) if reason == "unknown account"
    ));
    // An operated one still signs nothing Stark-only.
    for signer in signers {
        core.select_account(signer.clone()).unwrap();
        assert!(core.sign_hash_for_account(signer, "0x1".into()).is_err());
    }
}

/// A named change to a payload.
type Case = (&'static str, Box<dyn Fn(&mut Value)>);

/// `isVaultV15`: v14's rules over the rest, and `validPqState` over the maps.
#[test]
fn the_v15_validator_refuses_what_the_extension_refuses() {
    assert!(opens(&protected()));
    let cases: Vec<Case> = vec![
        (
            "a signer for an account the vault does not hold",
            Box::new(|p| p["pqSigners"]["SN_MAIN:0x123"] = p["pqSigners"][id(0)].clone()),
        ),
        (
            "a signer on Braavos (only OpenZeppelin can be protected)",
            Box::new(|p| p["pqSigners"][id(1)] = p["pqSigners"][id(0)].clone()),
        ),
        (
            "a signer on Ready's ladder",
            Box::new(|p| p["pqSigners"][id(2)] = p["pqSigners"][id(0)].clone()),
        ),
        (
            "a pending turn-on on an imported phrase's account",
            Box::new(|p| {
                let seeded = kept_ids(p).seeded;
                p["pqPending"][seeded] = p["pqPending"][id(3)].clone();
            }),
        ),
        (
            "a key one felt short",
            Box::new(|p| p["pqSigners"][id(0)]["publicKey"] = json!(["0x1"])),
        ),
        (
            "an SLH key at Falcon's length",
            Box::new(|p| p["pqSigners"][id(0)]["publicKey"] = falcon_key()),
        ),
        (
            "a key felt with a leading zero",
            Box::new(|p| p["pqSigners"][id(0)]["publicKey"] = json!(["0x01", "0x2"])),
        ),
        (
            "a key felt in upper case",
            Box::new(|p| p["pqSigners"][id(0)]["publicKey"] = json!(["0xA", "0x2"])),
        ),
        (
            "an unknown scheme",
            Box::new(|p| p["pqSigners"][id(0)]["scheme"] = 3.into()),
        ),
        (
            "an unknown mode",
            Box::new(|p| p["pqSigners"][id(0)]["mode"] = 0.into()),
        ),
        (
            "an unknown origin",
            Box::new(|p| p["pqSigners"][id(0)]["origin"] = "imported".into()),
        ),
        (
            "an extra key on a signer",
            Box::new(|p| p["pqSigners"][id(0)]["since"] = 1.into()),
        ),
        (
            "a pending turn-on without its hash",
            Box::new(|p| {
                p["pqPending"][id(3)]
                    .as_object_mut()
                    .unwrap()
                    .remove("transactionHash");
            }),
        ),
        (
            "a pending hash at the field prime",
            Box::new(|p| {
                p["pqPending"][id(3)]["transactionHash"] =
                    "0x800000000000011000000000000000000000000000000000000000000000001".into()
            }),
        ),
        (
            "a pending hash in upper case",
            Box::new(|p| p["pqPending"][id(3)]["transactionHash"] = "0xABC".into()),
        ),
        (
            "a `since` past `Number.MAX_SAFE_INTEGER`",
            Box::new(|p| p["pqPending"][id(3)]["since"] = (1_u64 << 53).into()),
        ),
        (
            "a negative `since`",
            Box::new(|p| p["pqPending"][id(3)]["since"] = (-1).into()),
        ),
        (
            "a null map: an optional key is absent or set",
            Box::new(|p| p["pqSigners"] = Value::Null),
        ),
        (
            "an array (`isRecord`)",
            Box::new(|p| p["pqPending"] = json!([])),
        ),
        (
            "signers in a v14 vault",
            Box::new(|p| {
                p["schemaVersion"] = 14.into();
                p.as_object_mut().unwrap().remove("pqPending");
            }),
        ),
        (
            "an empty map in a v13 vault",
            Box::new(|p| {
                p["schemaVersion"] = 13.into();
                p.as_object_mut().unwrap().remove("pqSigners");
                p["pqPending"] = json!({});
            }),
        ),
        (
            "a schema after 15",
            Box::new(|p| p["schemaVersion"] = 16.into()),
        ),
    ];
    for (why, change) in cases {
        let mut payload = protected();
        change(&mut payload);
        assert!(!opens(&payload), "{why}");
    }
    // The extension's own edges, accepted: a zero transaction hash is a felt, and `since` may be
    // the largest safe integer.
    let mut edges = protected();
    edges["pqPending"][id(3)]["transactionHash"] = "0x0".into();
    edges["pqPending"][id(3)]["since"] = ((1_u64 << 53) - 1).into();
    assert!(opens(&edges));
}

/// The container's version is the payload's schema: 15 opens only around a v15 payload, and a
/// container past 15 does not parse.
#[test]
fn the_container_and_the_payload_agree_on_15() {
    let v15 = protected();
    let (dir, _clock, core15) = core();
    let path = dir.path().to_string_lossy().to_string();
    seal_container_vault(&path, PASSWORD, 14, &v15.to_string()).unwrap();
    assert!(matches!(
        core15.unlock(PASSWORD.into()),
        Err(CoreError::Storage { .. })
    ));
    let (dir, _clock, _core) = core();
    let path = dir.path().to_string_lossy().to_string();
    seal_container_vault(&path, PASSWORD, 16, &v15.to_string()).unwrap();
    assert!(open_vault(&path, PASSWORD).is_err());
}
