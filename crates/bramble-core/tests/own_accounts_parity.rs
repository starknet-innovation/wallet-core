//! Adding the wallet's own accounts after onboarding (audit A15) against what the extension's own
//! code produced (`fixtures/extension-own-accounts.jsonl`, `bun run mobile:parity`):
//! `wallet.importOwnAccounts` through its background handler and vault service from the `before`
//! vault, the vault it wrote, each refusal, and the find-accounts row of an account already in the
//! wallet. The core's refusal reasons are the extension's texts in lower case, as every
//! `InvalidInput` reason is; the handler's request-parse error ("invalid import own accounts
//! request") has no counterpart, since the host passes typed selections, so those rows compare
//! with the vault service's own text.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::common;

use std::sync::Arc;

use bramble_core::testing::{found_recovery_candidate, open_vault, seal_container_vault};
use bramble_core::{AccountFamily, CoreError, Ladder, NetworkId, RecoverySelection, WalletCore};
use common::{Node, PASSWORD};
use serde_json::Value;
use starknet_wallet_core::accounts::scan::Found;
use starknet_wallet_core::felt;

fn rows() -> Vec<Value> {
    include_str!("fixtures/extension-own-accounts.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn block(name: &str) -> Vec<Value> {
    rows()
        .into_iter()
        .filter(|row| row["block"] == name)
        .collect()
}

fn before() -> Value {
    block("before")[0]["payload"].clone()
}

/// A core over a fresh directory holding `payload` (schema 14), unlocked.
fn unlocked(payload: &Value) -> (tempfile::TempDir, Arc<WalletCore>) {
    let (dir, _clock, core) = common::core();
    let path = dir.path().to_string_lossy().to_string();
    let version = payload["schemaVersion"].as_u64().unwrap() as u32;
    seal_container_vault(&path, PASSWORD, version, &payload.to_string()).unwrap();
    core.unlock(PASSWORD.into()).unwrap();
    (dir, core)
}

pub(crate) fn on_disk(dir: &tempfile::TempDir) -> Value {
    serde_json::from_str(&open_vault(&dir.path().to_string_lossy(), PASSWORD).unwrap()).unwrap()
}

/// The extension's selection, as the host passes it.
pub(crate) fn selection(value: &Value) -> RecoverySelection {
    let family = match value["accountContractType"].as_str().unwrap() {
        "openzeppelin" => AccountFamily::OpenZeppelin,
        "argent" => AccountFamily::Argent,
        "braavos" => AccountFamily::Braavos,
        other => panic!("unknown family {other}"),
    };
    let ladder = match value["derivation"].as_str() {
        None => None,
        Some("argentx-bip44") => Some(Ladder::ArgentX),
        Some("starknet-bip44") if family == AccountFamily::Argent => Some(Ladder::Account),
        Some("starknet-bip44") => None,
        Some(other) => panic!("unknown derivation {other}"),
    };
    RecoverySelection {
        family,
        account_index: value["accountIndex"].as_u64().unwrap() as u32,
        class_hash: value["classHash"].as_str().map(str::to_string),
        ladder,
        address: value["address"].as_str().map(str::to_string),
    }
}

pub(crate) fn selections(value: &Value) -> Vec<RecoverySelection> {
    value.as_array().unwrap().iter().map(selection).collect()
}

fn reason(error: CoreError) -> String {
    match error {
        CoreError::InvalidInput { reason } => reason,
        other => panic!("not refused as input: {other:?}"),
    }
}

#[test]
fn an_import_writes_the_vault_the_extension_writes() {
    let row = &block("import")[0];
    let (dir, core) = unlocked(&before());
    let added = core
        .import_own_accounts(NetworkId::Mainnet, selections(&row["selections"]))
        .unwrap();
    let expected: Vec<(&str, &str)> = row["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|account| {
            (
                account["id"].as_str().unwrap(),
                account["address"].as_str().unwrap(),
            )
        })
        .collect();
    let got: Vec<(&str, &str)> = added
        .iter()
        .map(|record| (record.id.as_str(), record.address.as_str()))
        .collect();
    assert_eq!(got, expected);
    assert_eq!(
        on_disk(&dir),
        row["after"],
        "every new account imported, the first active"
    );
    assert_eq!(core.active_account().unwrap().unwrap().id, expected[0].0);
}

#[test]
fn every_refusal_matches_the_extension_and_writes_nothing() {
    for row in block("refusal") {
        let name = row["name"].as_str().unwrap();
        let payload = row.get("payload").unwrap_or(&before()).clone();
        let (dir, core) = unlocked(&payload);
        let written = on_disk(&dir);
        let error = core
            .import_own_accounts(NetworkId::Mainnet, selections(&row["selections"]))
            .unwrap_err();
        let expected = row["vault"]
            .as_str()
            .or(row["handler"]["error"].as_str())
            .unwrap();
        assert_eq!(reason(error), expected.to_lowercase(), "{name}");
        assert_eq!(on_disk(&dir), written, "{name}: nothing written");
    }
}

#[test]
fn a_wallet_with_no_phrase_has_nothing_to_scan() {
    let row = block("refusal")
        .into_iter()
        .find(|row| row["name"] == "no phrase")
        .unwrap();
    let (_dir, core) = unlocked(&row["payload"]);
    let error = core
        .recovery_scan_next(NetworkId::Mainnet, None)
        .unwrap_err();
    let expected = row["handler"]["error"].as_str().unwrap().to_lowercase();
    assert_eq!(reason(error), expected);
}

/// The phrase's OpenZeppelin address at `index` on Mainnet, from `before`'s own records.
fn oz_address(payload: &Value, index: u64) -> String {
    payload["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|account| {
            account["accountContractType"] == "openzeppelin"
                && account["derivation"]["kind"] == "starknet-bip44"
                && account["derivation"]["accountIndex"] == index
        })
        .map(|account| account["address"].as_str().unwrap().to_string())
        .unwrap()
}

#[test]
fn the_scan_marks_every_account_already_held() {
    let payload = before();
    let held = |id: &str| {
        payload["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|account| account["id"] == id)
    };
    let duplicate = block("row")
        .into_iter()
        .find(|row| row["duplicate"] == true)
        .unwrap();
    let (_dir, core) = unlocked(&payload);
    // A Mainnet scan over a node where OZ 0, 1 and 3 are deployed: the held ones are marked.
    let mut node = Node::default();
    let third = {
        let (_dir, _clock, probe) = common::core();
        probe
            .import_wallet(PASSWORD.into(), common::PHRASE.into())
            .unwrap();
        probe
            .restore_recovered_accounts(NetworkId::Mainnet, vec![common::oz(3)])
            .unwrap()[0]
            .address
            .clone()
    };
    for address in [oz_address(&payload, 0), oz_address(&payload, 1), third] {
        node.deployed.insert(address);
    }
    let step = node.run_scan(&core, NetworkId::Mainnet);
    let oz: Vec<_> = step
        .candidates
        .iter()
        .filter(|candidate| candidate.family == AccountFamily::OpenZeppelin)
        .collect();
    assert_eq!(oz.len(), 3);
    for candidate in oz {
        let id = format!("SN_MAIN:{}", candidate.address);
        assert_eq!(candidate.already_added, held(&id), "{id}");
        if candidate.already_added {
            assert_eq!(candidate.hint, duplicate["hint"].as_str().unwrap());
            assert!(!candidate.selectable && !candidate.auto_select);
        } else {
            assert!(candidate.selectable && candidate.auto_select);
        }
    }
}

#[test]
fn an_already_added_row_reads_as_the_extensions() {
    for row in block("row") {
        let found = Found {
            family: AccountFamily::OpenZeppelin,
            ladder: Ladder::Account,
            class_hash: felt::parse("0x1").unwrap(),
            account_index: 0,
            address: felt::parse("0x1").unwrap(),
            deployed: row["deployed"] == true,
            funded: row["funded"] == true,
            live_class: None,
            restriction: None,
            privacy_elsewhere: row["name"] == "deployed, privacy elsewhere",
            pq: None,
        };
        let candidate = found_recovery_candidate(&found, row["duplicate"] == true);
        let name = format!("{} {}", row["name"], row["duplicate"]);
        assert_eq!(candidate.hint, row["hint"].as_str().unwrap(), "{name}");
        assert_eq!(candidate.selectable, row["enabled"] == true, "{name}");
        assert_eq!(candidate.note.as_deref(), row["note"].as_str(), "{name}");
        assert_eq!(candidate.already_added, row["duplicate"] == true);
    }
}

/// A record mobile keeps unoperated still holds its id: the scan marks it, and an import of its
/// coordinate is refused (the extension's `existingIds` and its held-id check read every vault
/// account). OZ 1 is kept here by sealing another key under it.
#[test]
fn a_kept_record_is_held_too() {
    let mut payload = before();
    let id = format!("SN_MAIN:{}", oz_address(&payload, 1));
    let keys = payload["signingKeys"].as_array_mut().unwrap();
    let other = keys[0]["privateKey"].clone();
    keys.iter_mut()
        .find(|key| key["accountId"] == id.as_str())
        .unwrap()["privateKey"] = other;
    let (_dir, core) = unlocked(&payload);
    assert!(core
        .unusable_accounts()
        .unwrap()
        .iter()
        .any(|account| account.id == id));
    let error = core
        .import_own_accounts(NetworkId::Mainnet, vec![common::oz(1)])
        .unwrap_err();
    assert_eq!(reason(error), "account already exists");
    let mut node = Node::default();
    node.deployed.insert(oz_address(&payload, 1));
    let step = node.run_scan(&core, NetworkId::Mainnet);
    let kept = step
        .candidates
        .iter()
        .find(|candidate| format!("SN_MAIN:{}", candidate.address) == id)
        .unwrap();
    assert!(kept.already_added && !kept.selectable);
}

/// A wallet still finding its accounts restores through `restore_recovered_accounts`, never this.
#[test]
fn a_wallet_still_finding_its_accounts_is_refused() {
    let (_dir, _clock, core) = common::pending();
    let error = core
        .import_own_accounts(NetworkId::Sepolia, vec![common::oz(0)])
        .unwrap_err();
    assert_eq!(reason(error), "finish finding your accounts first");
}
