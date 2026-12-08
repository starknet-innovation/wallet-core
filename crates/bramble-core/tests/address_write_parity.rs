//! Writing accounts found by address (audit A15c) against what the extension's own code produced
//! (`fixtures/extension-address-import.jsonl`, its `write` block): `wallet.importOwnAccounts`
//! with picks by address, each refusal, the network switch's projection of such a record, and
//! first run's `wallet.recoverAccounts` with one.
//!
//! The extension re-reads each address's owner inside the write (`verifyAddressSelections`). A
//! sans-IO core cannot, so the host runs `AddressLookup` again just before the write, and the
//! write accepts only a fresh proof from it: here each row's chain answers that lookup, and a
//! refusal it gives is the row's answer. Two recorded differences: the extension's request
//! reader refuses an OpenZeppelin pick with an address and a padded address before any read
//! ("invalid import own accounts request"), where the host passes typed selections and the core
//! refuses them as "invalid recovery account selection"; and refusal texts are in lower case, as
//! every `InvalidInput` reason is.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::address_import_parity::{answer, base, drive, spelled};
use crate::common;
use crate::own_accounts_parity::{on_disk, selections};

use std::sync::Arc;

use bramble_core::{AccountRecord, AddressLookup, CoreError, NetworkId, RpcRequest, WalletCore};
use common::{PASSWORD, PHRASE};
use serde_json::{json, Value};

fn writes() -> Vec<Value> {
    include_str!("fixtures/extension-address-import.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|row| row["block"] == "write")
        .collect()
}

// The reading `chain` holds for `address`, whatever its spelling.
fn reading_at(chain: &Value, address: &str) -> Value {
    chain
        .as_object()
        .unwrap()
        .iter()
        .find(|(key, _)| spelled(key) == spelled(address))
        .map_or(json!({"kind": "not-deployed"}), |(_, reading)| {
            reading.clone()
        })
}

/// The host's re-proof: a fresh lookup of each pick's address over the row's sources.
fn reprove(core: &Arc<WalletCore>, row: &Value) -> Result<(), CoreError> {
    for pick in row["selections"].as_array().unwrap() {
        let Some(address) = pick["address"].as_str() else {
            continue;
        };
        let primary = reading_at(&row["chain"], address);
        let witness = row
            .get("witness")
            .map_or_else(|| primary.clone(), |witness| reading_at(witness, address));
        let lookup = AddressLookup::new(core.clone(), NetworkId::Mainnet, address.to_string())?;
        drive(&lookup, &primary, &witness, false, "0x0")?;
    }
    Ok(())
}

fn reason(error: CoreError) -> String {
    match error {
        CoreError::InvalidInput { reason } => reason,
        other => panic!("not refused as input: {other:?}"),
    }
}

fn expected_refusal(row: &Value) -> String {
    match row["answer"]["error"].as_str().unwrap() {
        "invalid import own accounts request" => "invalid recovery account selection".into(),
        text => text.to_lowercase(),
    }
}

/// What the vault holds of the accounts, as the extension's `after` does.
fn accounts_of(vault: &Value) -> Value {
    json!({
        "accounts": vault["accounts"],
        "activeAccountId": vault["activeAccountId"],
        "accountProvenance": vault["accountProvenance"],
        "signingKeys": vault["signingKeys"],
    })
}

fn ids(records: &[AccountRecord]) -> Value {
    json!(records.iter().map(|record| &record.id).collect::<Vec<_>>())
}

fn answer_ids(row: &Value) -> Value {
    json!(row["answer"]["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|account| &account["id"])
        .collect::<Vec<_>>())
}

#[test]
fn picks_by_address_write_what_the_extension_writes_and_refuse_alike() {
    let rows = writes();
    let imports: Vec<&Value> = rows
        .iter()
        .filter(|row| row["flow"] == "importOwnAccounts")
        .collect();
    assert_eq!(imports.len(), 11);
    let (imported_dir, imported) = base();
    for row in imports {
        let name = row["name"].as_str().unwrap();
        let fresh;
        // The first row writes the vault the "imported" rows start from.
        let (dir, core) = if row["before"] == "imported" || name.starts_with("two picks") {
            (&imported_dir, &imported)
        } else {
            fresh = base();
            (&fresh.0, &fresh.1)
        };
        let written = on_disk(dir);
        let outcome = reprove(core, row).and_then(|()| {
            core.import_own_accounts(NetworkId::Mainnet, selections(&row["selections"]))
        });
        match outcome {
            Ok(added) => {
                assert_eq!(ids(&added), answer_ids(row), "{name}");
                assert_eq!(
                    accounts_of(&on_disk(dir)),
                    accounts_of(&row["after"]),
                    "{name}"
                );
            }
            Err(error) => {
                assert_eq!(reason(error), expected_refusal(row), "{name}");
                assert_eq!(on_disk(dir), written, "{name}: nothing written");
            }
        }
    }

    // The network switch projects a by-address record to its counterfactual on the other
    // network, as `ensureNetworkAccount` does: same key, class and salt.
    let projection = rows
        .iter()
        .find(|row| row["flow"] == "ensureNetworkAccount")
        .unwrap();
    imported
        .select_account(projection["source"].as_str().unwrap().into())
        .unwrap();
    let projected = imported
        .ensure_network_account(NetworkId::Sepolia)
        .unwrap()
        .unwrap();
    let expected = &projection["projected"];
    assert_eq!(json!(projected.id), expected["id"]);
    assert_eq!(json!(projected.address), expected["address"]);
    assert_eq!(json!(projected.class_hash), expected["classHash"]);
    assert_eq!(json!(projected.deployment_salt), expected["deploymentSalt"]);
}

#[test]
fn first_run_restores_a_pick_by_address() {
    let row = writes()
        .into_iter()
        .find(|row| row["flow"] == "recoverAccounts")
        .unwrap();
    let (dir, _clock, core) = common::core();
    core.import_wallet(PASSWORD.into(), PHRASE.into()).unwrap();
    reprove(&core, &row).unwrap();
    let restored = core
        .restore_recovered_accounts(NetworkId::Mainnet, selections(&row["selections"]))
        .unwrap();
    assert_eq!(ids(&restored), answer_ids(&row));
    assert_eq!(accounts_of(&on_disk(&dir)), accounts_of(&row["after"]));
}

#[test]
fn a_pick_by_address_needs_a_fresh_proof_and_survives_a_relock() {
    let rows = writes();
    let row = &rows[0];
    let (dir, clock, core) = common::core();
    core.import_wallet(PASSWORD.into(), PHRASE.into()).unwrap();
    core.restore_recovered_accounts(NetworkId::Mainnet, vec![common::oz(0)])
        .unwrap();
    // `all_account_records` lists operated records only; kept ones are listed elsewhere.
    let picks = selections(&row["selections"]);
    // No lookup in this session: refused, nothing written.
    let written = on_disk(&dir);
    let error = core
        .import_own_accounts(NetworkId::Mainnet, picks.clone())
        .unwrap_err();
    assert_eq!(reason(error), "wallet changed during the account check");
    // A lookup too old to stand for the chain now.
    reprove(&core, row).unwrap();
    clock.advance(60_001);
    let error = core
        .import_own_accounts(NetworkId::Mainnet, picks.clone())
        .unwrap_err();
    assert_eq!(reason(error), "wallet changed during the account check");
    assert_eq!(on_disk(&dir), written);
    // A proof belongs to the session it was found in: a lock and unlock drop it.
    reprove(&core, row).unwrap();
    core.lock();
    core.unlock(PASSWORD.into()).unwrap();
    let error = core
        .import_own_accounts(NetworkId::Mainnet, picks.clone())
        .unwrap_err();
    assert_eq!(reason(error), "wallet changed during the account check");
    // Fresh: written; a lock and unlock admit the records found by address again (vault_admit).
    reprove(&core, row).unwrap();
    core.import_own_accounts(NetworkId::Mainnet, picks).unwrap();
    let before = accounts_of(&on_disk(&dir));
    core.lock();
    core.unlock(PASSWORD.into()).unwrap();
    let operated: Vec<String> = core
        .all_account_records()
        .unwrap()
        .into_iter()
        .map(|record| record.id)
        .collect();
    for id in [
        "0x7e57ad0e55a11ce0000000000000000000000000000000000000000000398",
        "0x7e57ad0e55a11ce0000000000000000000000000000000000000000000399",
    ] {
        assert!(
            operated.contains(&format!("SN_MAIN:{id}")),
            "{id} operated after unlock"
        );
    }
    assert_eq!(accounts_of(&on_disk(&dir)), before);
}

/// A proof's age counts from the moment both sources agreed on the owner, not from the advisory
/// rounds the host may hold back after it.
#[test]
fn a_proof_ages_from_the_owner_agreement() {
    let rows = writes();
    let row = &rows[0];
    let (_dir, clock, core) = common::core();
    core.import_wallet(PASSWORD.into(), PHRASE.into()).unwrap();
    core.restore_recovered_accounts(NetworkId::Mainnet, vec![common::oz(0)])
        .unwrap();
    let picks = selections(&row["selections"]);
    let mut delayed = false;
    for pick in row["selections"].as_array().unwrap() {
        let Some(address) = pick["address"].as_str() else {
            continue;
        };
        let reading = reading_at(&row["chain"], address);
        let lookup = AddressLookup::new(core.clone(), NetworkId::Mainnet, address.into()).unwrap();
        let mut done = None;
        while done.is_none() {
            let requests = lookup.requests();
            let owner_round = !requests.witness.is_empty();
            let reply = |sent: &[RpcRequest]| {
                sent.iter()
                    .map(|request| answer(request, &reading, false, "0x0"))
                    .collect::<Vec<_>>()
            };
            done = lookup
                .submit(reply(&requests.primary), reply(&requests.witness))
                .unwrap();
            // The first lookup's owner agreed; its advisory rounds arrive a minute later.
            if !delayed && done.is_none() && owner_round && lookup.requests().witness.is_empty() {
                clock.advance(60_001);
                delayed = true;
            }
        }
    }
    let error = core
        .import_own_accounts(NetworkId::Mainnet, picks)
        .unwrap_err();
    assert_eq!(reason(error), "wallet changed during the account check");
}
