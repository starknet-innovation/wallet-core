//! A multisig's STRK20 CallSet against a hostile or confused co-owner: a tampered package is
//! dropped for good and never changes a sound round, late or repeated copies never roll a round
//! back, a rotated signer set stops every action on the old round, and only the wallet holding
//! the proof can relay it.

use super::multisig_key_tests::Pair;
use super::multisig_relay_tests::proved;
use super::multisig_spend_tests::{script, RECIPIENT};
use super::*;
use crate::{Strk20CallSetOffer as Offer, Strk20CallSetReview, Strk20SpendKind};

fn signer(core: &Arc<WalletCore>) -> String {
    core.account_records(NetworkId::Mainnet)
        .unwrap()
        .remove(0)
        .id
}

/// `content` gift-wrapped from wallet `from` to wallet `to` under the authorization identifier,
/// as a co-owner would publish it.
fn wrap(pair: &Pair, from: usize, to: usize, content: &str) -> Value {
    let recipient = pair.wallets[to].nostr_public_key().unwrap();
    let event = pair.wallets[from]
        .with_phrase(|phrase| {
            Ok(wallet_core::wrap_nostr_application_data(
                phrase,
                0,
                0,
                &recipient,
                crate::coordination::MULTISIG_STRK20_AUTHORIZATION_IDENTIFIER,
                content,
                NOW,
                None,
            )?)
        })
        .unwrap();
    serde_json::from_str(&event).unwrap()
}

/// A named change to a package's authorization.
type Mutation<'a> = (&'a str, &'a dyn Fn(&mut Value));

fn package(authorization: &Value) -> String {
    json!({"version": 1, "kind": "call-set", "authorization": authorization}).to_string()
}

fn callset_file(pair: &Pair, index: usize) -> std::path::PathBuf {
    pair.dirs[index].path().join(crate::privacy::callsets::FILE)
}

/// Wallet `index`'s stored authorization, as it would share it.
fn stored(pair: &Pair, index: usize) -> Value {
    let store: Value =
        serde_json::from_slice(&std::fs::read(callset_file(pair, index)).unwrap()).unwrap();
    store["rows"][0]["authorization"].clone()
}

fn cards(pair: &Pair, index: usize) -> Vec<Strk20CallSetReview> {
    let core = &pair.wallets[index];
    core.multisig_strk20_callsets(pair.record.id.clone(), pair.read_for(core))
        .unwrap()
}

/// A private send held by the sender and signed by it alone; the co-owner holds the key.
fn signed_once(pair: &Pair) -> Strk20CallSetReview {
    let script = script(pair);
    let session = script.open(Strk20SpendKind::PrivateSend);
    script.review(&session).unwrap();
    let held = script.hold(&session.confirm_multisig().unwrap());
    let sender = &pair.wallets[0];
    sender
        .sign_multisig_strk20_callset(held.id.clone(), signer(sender), pair.read_for(sender))
        .unwrap();
    assert_eq!(pair.import(&pair.share(), &pair.guids).received, 1);
    held
}

#[test]
fn a_tampered_package_is_dropped_and_never_changes_a_sound_round() {
    let pair = Pair::new();
    signed_once(&pair);
    let sound = stored(&pair, 0);
    let other_key =
        wallet_core::stark_public_key(&wallet_core::SecretFelt::new(wallet_core::Felt::from(7u64)))
            .unwrap();
    let sepolia = felt::canonical(&NetworkId::Sepolia.chain_id());
    let mutations: [Mutation; 16] = [
        ("amount", &|a| a["request"]["amount"] = json!("6")),
        ("recipient", &|a| {
            a["request"]["recipient"] = json!("0x1234")
        }),
        ("kind", &|a| a["request"]["kind"] = json!("withdraw")),
        ("token", &|a| a["request"]["token"] = json!("0x1234")),
        ("calldata", &|a| a["calls"][0]["calldata"][1] = json!("0x1")),
        ("pool", &|a| a["calls"][0]["contractAddress"] = json!("0x1")),
        ("entrypoint", &|a| {
            a["calls"][0]["entrypoint"] = json!("apply_actions")
        }),
        ("multisig", &|a| a["accountId"] = json!("another-multisig")),
        ("chain", &|a| a["chainId"] = json!(sepolia)),
        ("hash", &|a| a["hash"] = json!("0x1")),
        ("signature", &|a| a["fragments"][0]["s"] = json!("0x1")),
        ("signer", &|a| {
            a["fragments"][0]["publicKey"] = json!(other_key)
        }),
        ("state", &|a| a["state"] = json!("ready")),
        ("threshold", &|a| a["threshold"] = json!(1)),
        ("summary", &|a| {
            a["summary"] = json!(" Shared by a co-owner")
        }),
        ("signers", &|a| {
            let keys = a["signerPublicKeys"].as_array_mut().unwrap();
            keys.reverse();
        }),
    ];
    let send_each = || {
        for (name, mutate) in &mutations {
            let mut tampered = sound.clone();
            mutate(&mut tampered);
            assert_ne!(tampered, sound, "{name}");
            // Read and refused for good: the wrap is not held open for a retry.
            let outcome = pair.import(&wrap(&pair, 0, 1, &package(&tampered)), &pair.guids);
            assert_eq!(outcome.received, 1, "{name}");
        }
    };
    send_each();
    assert!(cards(&pair, 1).is_empty());

    assert_eq!(
        pair.import(&wrap(&pair, 0, 1, &package(&sound)), &pair.guids)
            .received,
        1
    );
    let before = cards(&pair, 1);
    assert_eq!(before.len(), 1);
    assert_eq!(
        (before[0].signed, before[0].amount.as_deref()),
        (1, Some("5"))
    );
    send_each();
    let after = cards(&pair, 1);
    assert_eq!(after.len(), 1);
    assert_eq!(
        (
            after[0].signed,
            &after[0].amount,
            &after[0].recipient,
            &after[0].fee_amount
        ),
        (
            1,
            &before[0].amount,
            &before[0].recipient,
            &before[0].fee_amount
        )
    );
    assert_eq!(stored(&pair, 1), sound);
    assert_eq!(
        after[0].recipient,
        Some(felt::canonical(&felt::parse(RECIPIENT).unwrap()))
    );
}

#[test]
fn late_or_repeated_copies_never_roll_a_round_back() {
    let pair = Pair::new();
    let script = script(&pair);
    let session = script.open(Strk20SpendKind::Unshield);
    script.review(&session).unwrap();
    let held = script.hold(&session.confirm_multisig().unwrap());
    let zero = stored(&pair, 0);
    let [sender, co_owner] = &pair.wallets;
    sender
        .sign_multisig_strk20_callset(held.id.clone(), signer(sender), pair.read_for(sender))
        .unwrap();
    let one = stored(&pair, 0);
    assert_eq!(pair.import(&pair.share(), &pair.guids).received, 1);
    pair.import(&wrap(&pair, 0, 1, &package(&one)), &pair.guids);
    co_owner
        .sign_multisig_strk20_callset(held.id.clone(), signer(co_owner), pair.read_for(co_owner))
        .unwrap();
    let ready = stored(&pair, 1);
    assert_eq!(ready["state"], "ready");

    // One sync per copy, since a gift wrap's timestamp is randomised and a sync's order is not
    // the publisher's. The proving wallet: the full round first, then its own older copies and
    // a repeat.
    for auth in [&ready, &one, &zero, &ready] {
        pair.sync(0, &[&wrap(&pair, 1, 0, &package(auth))], &pair.guids);
    }
    let card = &cards(&pair, 0)[0];
    assert_eq!((card.signed, card.threshold), (2, 2));
    assert!(card.prepared_here, "the held continuation is kept");
    assert_eq!(stored(&pair, 0), ready);

    // A wallet that has never seen the round, receiving it newest first.
    std::fs::remove_file(callset_file(&pair, 1)).unwrap();
    for auth in [&ready, &zero, &one] {
        pair.import(&wrap(&pair, 0, 1, &package(auth)), &pair.guids);
    }
    let card = &cards(&pair, 1)[0];
    assert_eq!((card.signed, card.threshold), (2, 2));
    assert_eq!(stored(&pair, 1), ready);
}

#[test]
fn a_rotated_signer_set_stops_every_action_on_the_old_round() {
    let pair = Pair::new();
    let (held, _) = proved(&pair, Strk20SpendKind::PrivateSend);
    let sender = &pair.wallets[0];
    let other_key =
        wallet_core::stark_public_key(&wallet_core::SecretFelt::new(wallet_core::Felt::from(7u64)))
            .unwrap();
    // Same threshold, one signer replaced.
    let rotated = [
        pair.guids[0].clone(),
        argent_multisig::signer_guid_hex(&other_key).unwrap(),
    ];
    let read = || {
        let read = sender
            .clone()
            .multisig_strk20_authority_read(pair.record.id.clone())
            .unwrap();
        finish_authority(&read, NetworkId::Mainnet, 2, &rotated);
        read
    };
    let id = &held.id;
    assert!(sender
        .multisig_strk20_callsets(pair.record.id.clone(), read())
        .unwrap()
        .is_empty());
    assert!(sender
        .sign_multisig_strk20_callset(id.clone(), signer(sender), read())
        .is_err());
    assert!(sender
        .share_multisig_strk20_callset(id.clone(), read(), NOW)
        .is_err());
    assert!(sender
        .clone()
        .submit_multisig_strk20_relay(id.clone(), read(), NOW)
        .is_err());
    // Nothing was destroyed: under the signer set it was signed for, the round is still sendable.
    assert_eq!(cards(&pair, 0)[0].offer, Offer::Send);
}

#[test]
fn only_the_wallet_holding_the_proof_can_relay_it() {
    let pair = Pair::new();
    let (held, _) = proved(&pair, Strk20SpendKind::Unshield);
    let [sender, co_owner] = &pair.wallets;
    let id = &held.id;
    // The co-owner signed the same round but never proved it.
    assert_eq!(cards(&pair, 1)[0].offer, Offer::Share);
    assert!(co_owner
        .clone()
        .submit_multisig_strk20_relay(id.clone(), pair.read_for(co_owner), NOW)
        .is_err());
    // The proving wallet's index still says proved, but the proof file is gone.
    let hash = id.rsplit(':').next().unwrap();
    std::fs::remove_file(
        pair.dirs[0]
            .path()
            .join(format!("strk20-callset-proof-{hash}.json")),
    )
    .unwrap();
    assert!(sender
        .clone()
        .submit_multisig_strk20_relay(id.clone(), pair.read_for(sender), NOW)
        .is_err());
}
