//! Audit L17: who may make a coordination sync read the chain. The extension trusts a saved
//! contact whose Stark key is in the package's own snapshot; here a record with a stored
//! authority also needs the sender to be a saved signer of that, so a contact cannot name itself
//! a signer and buy a read per wrap. Such a package is retried, not settled.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::multisig_support::fixture;
use crate::multisig_sync_import::{chain_at, nonce_of, proposal_package, receipts, share, sync};
use crate::multisig_tx_support::wallet;

use bramble_core::testing::nostr_public_key_at;
use serde_json::{json, Value};

#[test]
fn a_saved_non_member_naming_itself_in_the_snapshot_drives_no_read() {
    let net = fixture()["networks"][0].clone();
    let wallet = wallet(&net);
    let outsider = wallet.outsider();
    let outsider_key = wallet
        .core
        .account_records(wallet.network)
        .unwrap()
        .into_iter()
        .find(|account| account.id == outsider)
        .unwrap()
        .public_key;
    let phrase = fixture()["mnemonic"].as_str().unwrap().to_string();
    wallet
        .core
        .save_contact(
            wallet.network,
            "Not a signer".into(),
            format!("0x{}", "6".repeat(63)),
            Some(outsider_key.clone()),
            Some(nostr_public_key_at(&phrase, 1).unwrap()),
        )
        .unwrap();
    let guid = bramble_core::argent_signer_guid(outsider_key).unwrap();
    assert!(!wallet.guids().contains(&guid));
    let mut package: Value = serde_json::from_str(&proposal_package(&wallet)).unwrap();
    package["intent"]["configSnapshot"]["signerGuids"] = json!([guid]);
    package["intent"]["configSnapshot"]["threshold"] = json!(1);
    let package = package.to_string();
    let event = share(&wallet, &package);
    let chain = chain_at(&wallet, &nonce_of(&package));
    let (outcome, reads) = sync(&wallet, std::slice::from_ref(&event), &chain);
    assert_eq!(
        (reads, outcome.imported),
        (0, 0),
        "no chain read for a non-member"
    );
    assert!(receipts(&wallet).is_empty(), "retried, not settled");
    assert!(wallet
        .core
        .multisig_intents(wallet.multisig_id())
        .unwrap()
        .is_empty());
}
