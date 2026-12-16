//! Mobile's own privacy paths against the extension's, from `extension-privacy-wire.json`
//! (written by `bun run mobile:parity` from the extension's own code): viewing keys derived through
//! mobile's KMS glue, and the routing loader. The plan's bodies, every judged reply and every gate
//! are wallet-core's parity suites now (`crates/bramble-core/tests/privacy_parity.rs`,
//! `privacy_gates_parity.rs`), run over the same fixtures.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::wallet_privacy_support as privacy_support;

use bramble_core::testing::{privacy as hooks, strk20_viewing_key, strk20_viewing_public_key};
use bramble_core::{Ladder, NetworkId, PrivacyFailure, PrivacyPurpose, Strk20ProofError};
use privacy_support::{drive, mainnet_plan, steady, wallet, wire, Script, PHRASE};
use serde_json::Value;
use starknet_wallet_core::{derive_strk20_viewing_key, Felt, SecretFelt};

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

#[test]
fn viewing_keys_match_the_extension_krusty_path() {
    let wire = wire();
    let keys = &wire["viewingKeys"];
    let (chain, pool) = (text(&keys["chainId"]), text(&keys["pool"]));
    for account in keys["accounts"].as_array().unwrap() {
        let index = account["accountIndex"].as_u64().unwrap() as u32;
        let derived = strk20_viewing_key(PHRASE, index, chain, pool).unwrap();
        assert_eq!(derived, text(&account["viewingKey"]), "account {index}");
        let (public, scoped_pool) =
            strk20_viewing_public_key(PHRASE, Ladder::Account, index, NetworkId::Mainnet).unwrap();
        assert_eq!(scoped_pool, pool, "account {index}");
        assert_eq!(
            public,
            text(&account["viewingPublicKey"]),
            "account {index}"
        );
    }
    // Krusty's own vectors, through wallet-core's wrapper (mobile never names Krusty).
    for vector in keys["crate"].as_array().unwrap() {
        let private_key = SecretFelt::new(Felt::from_hex(text(&vector["privateKey"])).unwrap());
        let key = derive_strk20_viewing_key(
            &private_key,
            text(&vector["chainId"]),
            text(&vector["pool"]),
        )
        .unwrap();
        assert_eq!(
            key.expose_secret_hex().as_str(),
            text(&vector["viewingKey"])
        );
    }
    for refusal in keys["refusals"].as_array().unwrap() {
        assert!(refusal["refused"].as_bool().unwrap());
        assert!(strk20_viewing_key(PHRASE, 0, chain, text(&refusal["pool"])).is_err());
    }
}

#[test]
fn routing_matches_and_ohttp_is_never_routed() {
    let wire = wire();
    let routing = &wire["routing"];
    assert_eq!(
        text(&routing["bundled"]),
        include_str!("../generated/privacy.json")
    );
    assert_eq!(
        hooks::routed_networks(text(&routing["bundled"])),
        Some(vec![NetworkId::Mainnet])
    );
    for variant in ["ohttpEnabled", "ohttpRelay"] {
        assert_eq!(
            hooks::routed_networks(text(&routing[variant])),
            Some(vec![]),
            "{variant}"
        );
        assert!(
            !text(&routing[variant]).contains("discoveryUrl"),
            "{variant}"
        );
    }
    assert!(!bramble_core::privacy_configured(NetworkId::Sepolia));
}

/// `strk20RegistrationBlock` over the extension's scripted `get_public_key` replies, through
/// mobile's read plan for the same account (parity account 0, whose viewing public key the core
/// derives itself): zero and this wallet's key read on, another wallet's ends the read before any
/// key-bearing body, and an unreadable key is retried, then ends `RegistrationUnchecked`.
#[test]
fn the_pool_key_check_matches_strk20_registration_block() {
    let rules = crate::privacy_support::rules();
    let registration = &rules["registration"];
    let texts = &registration["texts"];
    assert_eq!(
        Strk20ProofError::OtherWallet.to_string(),
        text(&texts["otherWallet"])
    );
    assert_eq!(
        Strk20ProofError::RegistrationUnchecked.to_string(),
        text(&texts["unchecked"])
    );
    for row in registration["blocks"].as_array().unwrap() {
        // Mobile derives its own key inside the core; the only failure is a locked vault
        // (`PrivacyFailure::Locked`, `wallet_privacy_plan.rs`).
        if text(&row["derivation"]) == "fails" {
            continue;
        }
        // A fresh core per row: a matched key is remembered for the core's life, as the
        // extension's generator clears `poolKeyCache` between rows.
        let (_dir, core) = wallet();
        let script = Script {
            pool_key: Some(text(&row["reply"]).into()),
            ..Script::default()
        };
        let run = drive(&mainnet_plan(&core), script, &mut steady);
        // The same `starknet_call`: pool, `get_public_key`, the account, at the same block.
        let (body, _) = run
            .rpcs
            .iter()
            .find(|(_, purpose)| *purpose == PrivacyPurpose::PoolKey)
            .expect("a pool-key read");
        let sent: Value = serde_json::from_str(body).unwrap();
        let theirs = &row["calls"][0]["params"];
        let felt_of = |v: &Value| Felt::from_hex(text(v)).unwrap();
        for field in ["contract_address", "entry_point_selector"] {
            assert_eq!(
                felt_of(&sent["params"]["request"][field]),
                felt_of(&theirs["request"][field]),
                "{field}"
            );
        }
        let calldata = &sent["params"]["request"]["calldata"];
        assert_eq!(calldata.as_array().unwrap().len(), 1);
        assert_eq!(felt_of(&calldata[0]), felt_of(&registration["address"]));
        assert_eq!(sent["params"]["block_id"], theirs["block_id"], "{row}");
        let posts = run.posts.len();
        match row["block"]["privacyBlocker"].as_str() {
            None => {
                assert_eq!(run.count(PrivacyPurpose::PoolKey), 1, "{row}");
                assert!(run.count(PrivacyPurpose::PreflightCheck) >= 1, "{row}");
            }
            Some("other-wallet") => {
                assert_eq!(run.outcome, Some(Err(PrivacyFailure::OtherWallet)), "{row}");
                assert_eq!(posts, 0, "{row}");
            }
            // PRIVACY_REGISTRATION_UNCHECKED (`service`), after the plan's retries.
            Some("service") => {
                assert_eq!(text(&row["block"]["error"]), text(&texts["unchecked"]));
                assert_eq!(
                    run.outcome,
                    Some(Err(PrivacyFailure::RegistrationUnchecked)),
                    "{row}"
                );
                assert!(run.count(PrivacyPurpose::PoolKey) > 1, "{row}");
                assert_eq!(posts, 0, "{row}");
            }
            other => panic!("blocker {other:?}"),
        }
    }
}
