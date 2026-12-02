//! The extension's multisig STRK20 packages (`tests/fixtures/extension-strk20-multisig.jsonl`)
//! against this crate's wire checks: the parties and shared scalar, the key package, a CallSet
//! round co-signed and merged, the typed-data relay (which this build does not take yet), and
//! each co-owner package the extension's sync keeps or refuses.
//!
//! A co-owner package is kept here as `import_strk20_callset` keeps it: reviewed against the
//! chain's authority, then upserted. The vault, contacts and Nostr layers around it are covered
//! by `callsets_tests` and `multisig_key_tests`.

use serde_json::Value;
use wallet_core::accounts::multisig::{normalize, predict, signer_guid_hex, ArgentMultisigConfig};
use wallet_core::accounts::{AccountFamily, Ladder};
use wallet_core::dapp::typed_data::CheckedTypedData;
use wallet_core::{Felt, SecretFelt};

use super::wire::{Authorization, Fragment, Package, State};
use super::{config, Record, Store};
use crate::catalogs::multisig::argent_multisig_class;
use crate::coordination::{
    MULTISIG_STRK20_AUTHORIZATION_IDENTIFIER as CALL_SET, MULTISIG_STRK20_KEY_IDENTIFIER,
};
use crate::{felt, NetworkId};

const LINES: &str = include_str!("../../../tests/fixtures/extension-strk20-multisig.jsonl");
const TRANSACTIONS: &str =
    include_str!("../../../tests/fixtures/extension-multisig-transactions.json");

fn lines() -> impl Iterator<Item = Value> {
    LINES
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
}

fn case(name: &str) -> Value {
    lines()
        .find(|line| line["case"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn record() -> Record {
    serde_json::from_value(case("parties")["multisig"].clone()).unwrap()
}

fn route() -> config::Route {
    config::route_for(NetworkId::Mainnet).unwrap()
}

fn key() -> SecretFelt {
    let content = &case("key-wrap")["package"]["content"];
    SecretFelt::new(felt::parse(text(&content["viewingKey"])).unwrap())
}

/// The phrase the generator's signers come from (`multisigSigners`, OpenZeppelin accounts).
fn phrase() -> String {
    let fixture: Value = serde_json::from_str(TRANSACTIONS).unwrap();
    text(&fixture["mnemonic"]).to_string()
}

fn signer(index: u32) -> (SecretFelt, String) {
    let ladder = Ladder::vendor(AccountFamily::OpenZeppelin);
    let (pair, _) = wallet_core::account_keypair(&phrase(), None, ladder, index).unwrap();
    (pair.private_key, pair.public_key_x)
}

/// What a chain read of `keys` at `threshold` answers: the threshold and the GUIDs.
fn authority(keys: &Value, threshold: u32) -> (u32, Vec<Felt>) {
    let config = ArgentMultisigConfig {
        threshold,
        signer_public_keys: serde_json::from_value(keys.clone()).unwrap(),
    };
    let (config, guids) = normalize(&config, argent_multisig_class()).unwrap();
    (config.threshold, guids)
}

fn current() -> (u32, Vec<Felt>) {
    authority(
        &case("parties")["multisig"]["currentConfig"]["signerPublicKeys"],
        2,
    )
}

fn parse(content: &Value) -> Option<Authorization> {
    Authorization::parse(&content.to_string())
}

fn value(auth: &Authorization) -> Value {
    serde_json::to_value(auth).unwrap()
}

fn signed(index: u32, hash: &str) -> Fragment {
    let signature = wallet_core::sign_stark_hash(&signer(index).0, hash).unwrap();
    Fragment {
        public_key: signature.public_key,
        r: signature.r,
        s: signature.s,
    }
}

fn fragment_value(fragment: &Fragment) -> Value {
    serde_json::to_value(fragment).unwrap()
}

#[test]
fn the_parties_are_the_published_phrase_and_the_g5_multisig() {
    let parties = case("parties");
    for signer_line in parties["signers"].as_array().unwrap() {
        let index = signer_line["accountIndex"].as_u64().unwrap() as u32;
        let (_, public_key) = signer(index);
        assert_eq!(
            public_key,
            text(&signer_line["publicKey"]),
            "signer {index}"
        );
        assert_eq!(
            signer_guid_hex(&public_key).unwrap(),
            text(&signer_line["guid"])
        );
    }
    let record = record();
    assert!(crate::multisig_store::is_record(&record));
    let deployment = &parties["multisig"]["deployment"];
    let config = ArgentMultisigConfig {
        threshold: 2,
        signer_public_keys: serde_json::from_value(deployment["signerPublicKeys"].clone()).unwrap(),
    };
    let predicted = predict(&config, text(&deployment["salt"]), argent_multisig_class()).unwrap();
    assert_eq!(predicted.address, record.address);

    // `deriveStrk20ViewingKey(deriveStarknetKeypair(parity phrase, 0, 9))`, scoped to the pool.
    let route = route();
    let scalar = crate::testing::strk20_viewing_key(
        &phrase(),
        9,
        &felt::canonical(&route.network.chain_id()),
        &felt::canonical(&route.pool),
    )
    .unwrap();
    assert_eq!(scalar, felt::canonical(key().expose_secret()));
}

#[test]
fn the_extensions_key_package_is_an_offer_for_this_multisig() {
    let line = case("key-wrap");
    let package = &line["package"];
    assert_eq!(text(&package["identifier"]), MULTISIG_STRK20_KEY_IDENTIFIER);
    let content = &package["content"];
    let route = route();
    assert_eq!(
        text(&content["chainId"]),
        felt::canonical(&route.network.chain_id())
    );
    assert_eq!(text(&content["poolAddress"]), felt::canonical(&route.pool));
    let record = record();
    assert!(super::super::multisig_key::is_key_offer(
        &record,
        &content.to_string()
    ));
    let mut other = content.clone();
    other["multisigId"] = "SN_MAIN:0x1".into();
    assert!(!super::super::multisig_key::is_key_offer(
        &record,
        &other.to_string()
    ));
    assert_eq!(line["synced"]["strk20Key"], "stored");
}

/// A proposes, B imports and signs, A merges B's return: each step's record is the extension's.
fn co_signs(kind: &str) {
    let held = case(&format!("held-{kind}"));
    let cosign = case(&format!("callset-cosign-{kind}"));
    let (record, route, key, authority) = (record(), route(), key(), current());

    let proposal = &held["proposal"];
    assert_eq!(text(&proposal["identifier"]), CALL_SET);
    let received = parse(&proposal["content"]).expect("the proposal parses");
    assert_eq!(value(&received), cosign["received"]);
    // The extension writes the request's amount in hex (`0xde0b6b3a7640000`); it reviews as is.
    let (_, fee) = received
        .review(&record, &route, &authority, &key)
        .expect("the proposal reviews");
    // The CallSet signs for the relay fee the held plan froze.
    let plan = &held["heldRows"][0]["plan"]["feeAction"];
    let fee = fee.expect("a relayed CallSet carries its fee");
    assert_eq!(felt::canonical(&fee.token), text(&plan["token"]));
    assert_eq!(felt::canonical(&fee.recipient), text(&plan["recipient"]));
    assert_eq!(format!("{:#x}", fee.amount), text(&plan["amount"]));

    // Krusty's signatures are deterministic: A's fragment is A's, B's is B's.
    assert_eq!(
        fragment_value(&signed(0, &received.hash)),
        fragment_value(&received.fragments[0])
    );
    let mut ready = received.clone();
    ready.insert(signed(1, &received.hash));
    assert!(ready.state == State::Ready);
    ready.review(&record, &route, &authority, &key).unwrap();
    let cosigned = &cosign["cosigned"];
    assert_eq!(
        (text(&cosigned["from"]), text(&cosigned["identifier"])),
        ("B", CALL_SET)
    );
    let package = Package {
        version: 1,
        kind: "call-set".into(),
        authorization: &ready,
    };
    assert_eq!(serde_json::to_value(package).unwrap(), cosigned["content"]);
    assert_eq!(cosign["signed"]["id"], received.id.as_str());

    // A holds its collecting round and merges B's ready one over it. Soundness is the review's
    // (above); this is the merge of fragments over a sound stored round.
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::load(dir.path()).unwrap();
    assert!(store.upsert(dir.path(), received, None, |_| true).unwrap());
    let returned = parse(&cosigned["content"]).unwrap();
    assert!(store.upsert(dir.path(), returned, None, |_| true).unwrap());
    let merged = Store::load(dir.path()).unwrap();
    let row = merged.get(&ready.id).unwrap();
    assert_eq!(
        value(&row.authorization),
        cosigned["content"]["authorization"]
    );
}

#[test]
fn a_private_send_callset_is_co_signed_and_merged_as_the_extension_does() {
    co_signs("transfer");
}

#[test]
fn an_unshield_callset_is_co_signed_and_merged_as_the_extension_does() {
    co_signs("withdraw");
}

#[test]
fn a_typed_data_relay_invite_is_recognised_and_not_imported() {
    // The extension stores the invite (`receivedInvite`); this build takes no typed-data relay
    // yet (step 4c), so its sync passes over the package rather than misreading it.
    let line = case("relay-invite-wrap");
    let invite = &line["invite"];
    assert_eq!(text(&invite["identifier"]), CALL_SET);
    let content = invite["content"].to_string();
    assert!(Authorization::is_relay(&content));
    assert!(Authorization::parse(&content).is_none());
    assert!(!line["receivedInvite"].is_null());
}

#[test]
fn a_relays_fragments_sign_the_typed_data_hash_this_core_computes() {
    let line = case("relay-fragments");
    let merged = &line["merged"];
    let typed = wallet_core::js::json::parse(&merged["typedData"].to_string()).unwrap();
    let checked = CheckedTypedData::check(&typed, &crate::dapp::DAPP_POLICY.typed_data).unwrap();
    let account = felt::parse(&record().address).unwrap();
    let hash = checked
        .message_hash_for_chain(&account, &NetworkId::Mainnet.chain_id())
        .unwrap();
    assert_eq!(felt::canonical(&hash), text(&merged["messageHash"]));
    let fragments = &line["fragments"];
    for (index, name) in [(0, "own"), (1, "cosigner"), (4, "stranger")] {
        assert_eq!(
            fragment_value(&signed(index, text(&merged["messageHash"]))),
            fragments[name],
            "{name}"
        );
    }
    // In GUID order, and the stranger is no member.
    assert_eq!(merged["fragments"][0], fragments["own"]);
    assert_eq!(merged["fragments"][1], fragments["cosigner"]);
    let members = merged["signerPublicKeys"].as_array().unwrap();
    assert!(!members.contains(&fragments["stranger"]["publicKey"]));
    assert!(line["strangerMerged"].is_null() && line["repeated"].is_null());
}

#[test]
fn co_owner_packages_are_kept_or_refused_as_the_extensions_sync_does() {
    let (record, route, key) = (record(), route(), key());
    let members = &case("parties")["multisig"]["currentConfig"]["signerPublicKeys"];
    let mut seen = 0;
    for line in lines().filter(|line| text(&line["case"]).starts_with("import-callset-")) {
        let name = text(&line["case"]);
        let content = &line["package"];
        let auth = parse(content).unwrap_or_else(|| panic!("{name}: package unread"));
        assert_eq!(
            value(&auth),
            content["authorization"],
            "{name}: kept verbatim"
        );

        let chain = &line["chain"];
        let keys = chain.get("signerPublicKeys").unwrap_or(members);
        let threshold = chain["threshold"].as_u64().unwrap_or(2) as u32;
        let authority = authority(keys, threshold);
        let stored = if auth.review(&record, &route, &authority, &key).is_ok() {
            let dir = tempfile::tempdir().unwrap();
            let id = auth.id.clone();
            let sound = |row: &Authorization| row.is_sound(&record, &route, &key);
            assert!(Store::load(dir.path())
                .unwrap()
                .upsert(dir.path(), auth.clone(), None, sound)
                .unwrap());
            value(
                &Store::load(dir.path())
                    .unwrap()
                    .get(&id)
                    .unwrap()
                    .authorization,
            )
        } else {
            Value::Null
        };
        assert_eq!(stored, line["stored"], "{name}: stored");
        // `isMultisigStrk20Authorization` takes no record or route; `is_sound` reads both, so a
        // package for another chain or pool is unsound here but sound to the extension. Neither
        // stores it.
        if !matches!(
            name,
            "import-callset-wrong-chain" | "import-callset-wrong-pool"
        ) {
            assert_eq!(
                auth.is_sound(&record, &route, &key),
                line["valid"].as_bool().unwrap(),
                "{name}: valid"
            );
        } else {
            assert!(!auth.is_sound(&record, &route, &key) && line["valid"] == true);
        }
        seen += 1;
    }
    assert_eq!(seen, 12);
}

/// A request's amount reads in the core's decimal or the extension's canonical hex, and in no
/// other spelling.
#[test]
fn a_request_amount_reads_in_decimal_or_canonical_hex_only() {
    let content = &case("held-transfer")["proposal"]["content"];
    let with = |amount: &str| {
        let mut content = content.clone();
        content["authorization"]["request"]["amount"] = amount.into();
        parse(&content).unwrap().request.action()
    };
    let one = with("1000000000000000000").unwrap();
    assert_eq!(with("0xde0b6b3a7640000"), Some(one));
    for refused in [
        "0xDE0B6B3A7640000",
        "0x0de0b6b3a7640000",
        "0x",
        "0x0",
        "0",
        "01",
        "+1",
        " 1",
    ] {
        assert_eq!(with(refused), None, "{refused}");
    }
}
