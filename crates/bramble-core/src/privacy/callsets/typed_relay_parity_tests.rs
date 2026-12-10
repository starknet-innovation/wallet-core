//! The extension's typed-data relay (`tests/fixtures/extension-strk20-typed-relay.jsonl`)
//! against this crate: `reviewMultisigStrk20TypedData` over the parity multisig's own scope.

use serde_json::Value;
use wallet_core::js::json::{self as js, JsValue};
use wallet_core::portfolio::model::TokenConfig;

use super::typed_review::{review, Scope};
use crate::{felt, NetworkId};

const LINES: &str = include_str!("../../../tests/fixtures/extension-strk20-typed-relay.jsonl");

pub(super) fn case(name: &str) -> Value {
    LINES
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|line| line["case"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

pub(super) fn js(value: &Value) -> JsValue {
    js::parse(&value.to_string()).unwrap()
}

pub(super) fn tokens() -> Vec<TokenConfig> {
    let strk = case("parties")["strk"].as_str().unwrap().to_string();
    vec![TokenConfig {
        id: format!("SN_MAIN:STRK:{strk}"),
        network: NetworkId::Mainnet,
        address: strk,
        symbol: "STRK".into(),
        name: "Starknet Token".into(),
        decimals: 18,
    }]
}

#[test]
fn the_typed_data_review_is_the_extensions() {
    let line = case("typed-review");
    let scope = &line["scope"];
    let tokens = tokens();
    let scope = Scope {
        account: felt::parse(scope["accountAddress"].as_str().unwrap()).unwrap(),
        network: NetworkId::Mainnet,
        pool: felt::parse(scope["poolAddress"].as_str().unwrap()).unwrap(),
        tokens: &tokens,
    };
    let now = line["nowSeconds"].as_u64().unwrap();
    let verdicts = line["verdicts"].as_array().unwrap();
    for verdict in verdicts {
        let name = verdict["name"].as_str().unwrap();
        let hash = felt::parse(verdict["messageHash"].as_str().unwrap()).unwrap();
        let got = review(&js(&verdict["typedData"]), &hash, now, &scope)
            .map(|review| serde_json::json!({"lines": review.lines, "title": review.title}));
        assert_eq!(got.unwrap_or(Value::Null), verdict["review"], "{name}");
    }
    assert_eq!(verdicts.len(), 11);
}

/// A fixture line read with its keys in the order written: `serde_json` sorts them, and the
/// extension's merge compares typed data as text.
fn raw(name: &str) -> JsValue {
    LINES
        .lines()
        .map(|line| js::parse(line).unwrap())
        .find(|line| line.get("case").and_then(JsValue::as_str) == Some(name))
        .unwrap_or_else(|| panic!("no case {name}"))
}

fn at<'a>(value: &'a JsValue, path: &[&str]) -> &'a JsValue {
    path.iter().fold(value, |value, key| {
        value.get(key).unwrap_or_else(|| panic!("no {key}"))
    })
}

fn record() -> super::Record {
    serde_json::from_value(case("parties")["multisig"].clone()).unwrap()
}

fn authority(keys: &Value) -> (u32, Vec<wallet_core::Felt>) {
    let keys: Vec<String> = serde_json::from_value(keys.clone()).unwrap();
    let guids = keys
        .iter()
        .map(|key| {
            wallet_core::accounts::multisig::signer_guid(&felt::parse(key).unwrap()).unwrap()
        })
        .collect();
    (2, guids)
}

fn current() -> (u32, Vec<wallet_core::Felt>) {
    authority(&case("parties")["multisig"]["currentConfig"]["signerPublicKeys"])
}

fn json(invite: &Invite) -> Value {
    serde_json::from_str(&invite.json()).unwrap()
}

/// `importRelay`'s keep rule after the sender check: the invite checks, binds and reviews.
fn kept(invite: &JsValue) -> Option<Invite> {
    let record = record();
    let route = crate::privacy::config::route_for(NetworkId::Mainnet).unwrap();
    let tokens = tokens();
    let scope = Scope {
        account: felt::parse(&record.address).unwrap(),
        network: NetworkId::Mainnet,
        pool: felt::parse(&route.pool_address).unwrap(),
        tokens: &tokens,
    };
    let now = case("parties")["nowSeconds"].as_u64().unwrap();
    let invite = Invite::read(invite, NetworkId::Mainnet)?;
    (invite.is_bound(&record, &current())
        && review(invite.typed_data(), &invite.message_hash, now, &scope).is_some())
    .then_some(invite)
}

use super::relay_invite::{package, package_invite, Fragment, Invite, Store, Upsert};

#[test]
fn a_co_owners_invite_is_kept_or_refused_as_the_extension_does() {
    let names = [
        "valid",
        "unsigned",
        "tampered-typed-data",
        "wrong-chain",
        "expired",
        "other-spender",
        "duplicate-fragment",
        "stranger-fragment",
        "with-proof",
        "bad-id",
        "other-threshold",
        "relabelled",
    ];
    for name in names {
        let line = raw(&format!("import-invite-{name}"));
        let fixture = case(&format!("import-invite-{name}"));
        let content = at(&line, &["package"]).to_json();
        let invite = package_invite(&content).unwrap();
        // Departure: the extension's `isMultisigStrk20RelayInvite` hashes with the typed data's
        // own chain, so another chain's invite reads and is refused only by the review; this
        // read hashes for the multisig's chain and refuses it there. Neither keeps it.
        let valid = fixture["valid"].as_bool().unwrap() && name != "wrong-chain";
        assert_eq!(
            Invite::read(&invite, NetworkId::Mainnet).is_some(),
            valid,
            "{name}: valid"
        );
        assert_eq!(
            kept(&invite)
                .map(|invite| json(&invite))
                .unwrap_or(Value::Null),
            fixture["stored"],
            "{name}: stored"
        );
        // Kept or not, the wrap is settled: only a full store waits.
        assert_eq!(fixture["synced"]["received"], 1, "{name}");
    }
}

#[test]
fn a_reordered_copy_of_a_kept_round_conflicts_and_the_first_stays() {
    let line = raw("import-invite-reordered-conflict");
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::load(dir.path()).unwrap();
    let read = |key: &str| {
        let invite = package_invite(&at(&line, &[key]).to_json()).unwrap();
        kept(&invite).unwrap()
    };
    let (first, second) = (read("first"), read("second"));
    assert_eq!(first.message_hash, second.message_hash, "the same round");
    let network = NetworkId::Mainnet;
    let now = case("parties")["nowSeconds"].as_u64().unwrap();
    assert_eq!(
        store.upsert(dir.path(), &first, network, now).unwrap(),
        Upsert::Stored
    );
    assert_eq!(
        store.upsert(dir.path(), &second, network, now).unwrap(),
        Upsert::Conflict
    );
    let stored = Store::load(dir.path())
        .unwrap()
        .get(&first.id, network)
        .unwrap();
    assert_eq!(
        json(&stored),
        case("import-invite-reordered-conflict")["stored"]
    );
}

#[test]
fn fragments_add_and_merge_as_the_extensions() {
    let line = raw("invite-fragments");
    let fixture = case("invite-fragments");
    let invite = |name: &str| Invite::read(at(&line, &["invites", name]), NetworkId::Mainnet);
    let fragment = |name: &str| {
        let part = &fixture["fragments"][name];
        Fragment {
            public_key: part["publicKey"].as_str().unwrap().into(),
            r: part["r"].as_str().unwrap().into(),
            s: part["s"].as_str().unwrap().into(),
        }
    };
    let (empty, mine, yours) = (
        invite("empty").unwrap(),
        invite("mine").unwrap(),
        invite("yours").unwrap(),
    );
    let reordered = invite("reordered").unwrap();
    let added = |got: Option<Invite>| got.map(|invite| json(&invite)).unwrap_or(Value::Null);
    let expected = &fixture["added"];
    assert_eq!(
        added(mine.with_fragment(fragment("cosigner"))),
        expected["cosigner"]
    );
    assert_eq!(added(empty.with_fragment(fragment("own"))), expected["own"]);
    assert_eq!(
        added(mine.with_fragment(fragment("own"))),
        expected["repeated"]
    );
    assert_eq!(
        added(mine.with_fragment(fragment("stranger"))),
        expected["stranger"]
    );
    let mut wrong = fragment("own");
    wrong.r = fragment("cosigner").r;
    assert_eq!(added(empty.with_fragment(wrong)), Value::Null, "wrongHash");
    assert!(expected["wrongHash"].is_null());

    let merged = &fixture["merged"];
    assert_eq!(added(mine.merged(&reordered)), merged["conflict"]);
    assert_eq!(added(mine.merged(&yours)), merged["distinct"]);
    assert_eq!(added(mine.merged(&mine)), merged["duplicate"]);
    assert_eq!(added(yours.merged(&mine)), merged["reversed"]);

    let pair = |parts: [&str; 2]| {
        let mut value = fixture["invites"]["mine"].clone();
        value["fragments"] = Value::Array(
            parts
                .iter()
                .map(|p| fixture["fragments"][*p].clone())
                .collect(),
        );
        Invite::read(&js(&value), NetworkId::Mainnet).is_some()
    };
    assert_eq!(pair(["own", "cosigner"]), fixture["valid"]["sortedPair"]);
    assert_eq!(pair(["cosigner", "own"]), fixture["valid"]["reversedOrder"]);
}

#[test]
fn the_shared_invite_is_the_extensions_package() {
    let line = raw("relay-invite-signed");
    let signed = Invite::read(at(&line, &["signedInvite"]), NetworkId::Mainnet).unwrap();
    let content = at(&line, &["returnedInvite", "content"]);
    assert_eq!(package(&signed), content.to_json());
    assert!(signed.is_bound(&record(), &current()));
}

#[test]
fn a_rotation_after_the_invite_unbinds_it() {
    let line = raw("relay-sign-after-rotation");
    let fixture = case("relay-sign-after-rotation");
    let invite = Invite::read(at(&line, &["invite"]), NetworkId::Mainnet).unwrap();
    assert!(invite.is_bound(&record(), &current()));
    assert!(!invite.is_bound(&record(), &authority(&fixture["chain"]["signerPublicKeys"])));
    assert_eq!(
        fixture["signed"]["error"],
        "Invalid Argent multisig private proof"
    );
}
