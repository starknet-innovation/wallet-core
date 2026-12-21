//! Sharing a stored intent over Nostr (`wallet.shareArgentMultisigIntent`,
//! `multisig-coordination-ops.ts:322-374`, `multisig-nostr-publish.ts:59-147`), over G5's fixture
//! multisig with the co-signer (the published phrase's Nostr address 1) saved. Mirrors
//! `background-argent-multisig-coordination.test.ts` "coordinates a 2-of-2 intent across separate
//! wallet stores" and "uses one custom relay as a replacement for the reviewed defaults"; the
//! extension's texts are copied from `shareIntent`.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::multisig_sync_import::{
    chain_at, cosigned, intent_id, nonce_of, proposal_package, share, sync, with_calls,
};
use crate::multisig_tx_support::*;

use bramble_core::testing::{nostr_public_key_at, open_gift_wrap};
use bramble_core::{argent_signer_guid, CoreError, NostrPublishPlan, NostrShareOutcome};
use serde_json::{json, Value};

const NOW: u64 = NOW_MS / 1_000;
const RELAY: &str = "wss://relay.team.example";
const NO_CARD: &str = "Save a co-signer wallet card before sharing securely";

fn phrase() -> String {
    crate::multisig_support::fixture()["mnemonic"]
        .as_str()
        .unwrap()
        .into()
}

fn refusal(error: CoreError) -> String {
    match error {
        CoreError::InvalidInput { reason } => reason,
        other => panic!("{other:?}"),
    }
}

/// The co-signer's wallet holding the fixture proposal, imported by a sync.
fn holding_proposal() -> (Wallet, String) {
    let wallet = cosigned();
    let proposal = proposal_package(&wallet);
    {
        let chain = chain_at(&wallet, &nonce_of(&proposal));
        let (outcome, _) = sync(&wallet, &[share(&wallet, &proposal)], &chain);
        assert_eq!(outcome.imported, 1);
    }
    (wallet, intent_id(&proposal))
}

/// The gift wraps a plan sends, as events.
fn events(plan: &NostrPublishPlan) -> Vec<Value> {
    plan.event_frames()
        .iter()
        .map(|frame| {
            let frame: Value = serde_json::from_str(frame).unwrap();
            assert_eq!(frame[0], "EVENT");
            frame[1].clone()
        })
        .collect()
}

fn ok(event: &Value, accepted: bool, message: &str) -> String {
    json!(["OK", event["id"], accepted, message]).to_string()
}

/// Replaces the stored intents file with `intents`.
fn store_intents(wallet: &Wallet, intents: Vec<Value>) {
    let file = json!({"version": 1, "intents": intents});
    std::fs::write(
        wallet.dir.path().join("multisig-intents.json"),
        file.to_string(),
    )
    .unwrap();
}

fn stored_intents(wallet: &Wallet) -> Vec<Value> {
    let text = std::fs::read_to_string(wallet.dir.path().join("multisig-intents.json")).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    file["intents"].as_array().unwrap().clone()
}

// "coordinates a 2-of-2 intent across separate wallet stores" (`recipients: 1, relays: 1,
// totalRecipients: 1` over one custom relay), and the custom relay replacing the defaults.
#[test]
fn shares_a_stored_intent_with_the_saved_cosigner() {
    let (wallet, id) = holding_proposal();
    wallet.core.set_nostr_relay_url(RELAY.into()).unwrap();
    let plan = wallet.core.share_multisig_intent(id.clone(), NOW).unwrap();
    assert_eq!(plan.relay_urls(), [RELAY]);
    let sent = events(&plan);
    assert_eq!(sent.len(), 1);
    let (content, identifier, sender) = open_gift_wrap(&phrase(), 1, &sent[0].to_string()).unwrap();
    let stored = wallet.core.multisig_intents(wallet.multisig_id()).unwrap();
    assert_eq!(content, stored[0].package);
    assert_eq!(identifier, "bramble.multisig");
    assert_eq!(sender, wallet.core.nostr_public_key().unwrap());
    assert_eq!(
        sent[0]["tags"][0],
        json!(["p", nostr_public_key_at(&phrase(), 1).unwrap()])
    );

    assert!(!plan.durable());
    plan.accept_frame(0, ok(&sent[0], true, ""));
    assert!(plan.durable());
    assert_eq!(
        plan.outcome().unwrap(),
        NostrShareOutcome {
            recipients: 1,
            relays: 1,
            total_recipients: 1,
        }
    );

    // Shared again, as the extension's test does: a new wrap of the same package.
    let again = events(&wallet.core.share_multisig_intent(id, NOW).unwrap());
    assert_ne!(again[0]["id"], sent[0]["id"]);
}

// Two co-signer cards with different Nostr keys, one acknowledged: the outcome counts the
// recipient a relay holds against all the wraps (`totalRecipients`).
#[test]
fn counts_only_the_recipients_a_relay_acknowledged() {
    let (wallet, id) = holding_proposal();
    wallet.core.set_nostr_relay_url(RELAY.into()).unwrap();
    let cosigner = wallet.core.contacts(wallet.network).unwrap().remove(0);
    wallet
        .core
        .save_contact(
            wallet.network,
            "Co-signer's other device".into(),
            format!("0x{}", "6".repeat(63)),
            cosigner.public_key_x.clone(),
            Some(nostr_public_key_at(&phrase(), 2).unwrap()),
        )
        .unwrap();
    let plan = wallet.core.share_multisig_intent(id, NOW).unwrap();
    let sent = events(&plan);
    assert_eq!(sent.len(), 2);
    let mut tagged: Vec<Value> = sent
        .iter()
        .map(|event| event["tags"][0][1].clone())
        .collect();
    tagged.sort_by_key(|key| key.to_string());
    let mut expected = vec![
        json!(nostr_public_key_at(&phrase(), 1).unwrap()),
        json!(nostr_public_key_at(&phrase(), 2).unwrap()),
    ];
    expected.sort_by_key(|key| key.to_string());
    assert_eq!(tagged, expected);

    plan.accept_frame(0, ok(&sent[0], true, ""));
    assert_eq!(
        plan.outcome().unwrap(),
        NostrShareOutcome {
            recipients: 1,
            relays: 1,
            total_recipients: 2,
        }
    );
}

// `publishWithPool`'s "Nostr relays are unavailable", which `shareIntent` answers in its words.
#[test]
fn nothing_accepted_is_unavailable() {
    let (wallet, id) = holding_proposal();
    for reply in [None, Some((false, "blocked: no"))] {
        let plan = wallet.core.share_multisig_intent(id.clone(), NOW).unwrap();
        assert_eq!(plan.relay_urls().len(), 2, "the reviewed defaults");
        let sent = events(&plan);
        if let Some((accepted, message)) = reply {
            plan.accept_frame(0, ok(&sent[0], accepted, message));
            plan.accept_frame(1, ok(&sent[0], accepted, message));
        }
        assert!(!plan.durable());
        assert!(matches!(
            plan.outcome(),
            Err(CoreError::Coordination { reason })
                if reason == "Secure co-signer sharing is unavailable. Try again shortly"
        ));
    }
}

#[test]
fn refusals_in_the_extensions_order_and_words() {
    let (wallet, id) = holding_proposal();
    for bad in [String::new(), "x".repeat(257)] {
        let error = wallet.core.share_multisig_intent(bad, NOW).err().unwrap();
        assert_eq!(refusal(error), "invalid Nostr multisig share request");
    }
    // 256 UTF-16 units (512 UTF-8 bytes) is inside the extension's cap.
    for unknown in [format!("{}:0x1", wallet.multisig_id()), "é".repeat(256)] {
        let error = wallet
            .core
            .share_multisig_intent(unknown, NOW)
            .err()
            .unwrap();
        assert_eq!(refusal(error), "Argent multisig intent not found");
    }

    // Two cards with the co-signer's Nostr key: one wrap.
    let cosigner = wallet.core.contacts(wallet.network).unwrap().remove(0);
    wallet
        .core
        .save_contact(
            wallet.network,
            "Co-signer again".into(),
            format!("0x{}", "6".repeat(63)),
            cosigner.public_key_x.clone(),
            cosigner.nostr_public_key.clone(),
        )
        .unwrap();
    let plan = wallet.core.share_multisig_intent(id.clone(), NOW).unwrap();
    assert_eq!(plan.event_frames().len(), 1);

    // Only cards that each fail one rule: another network, this wallet's own Nostr key, and a
    // Stark key outside the signer set. Each at its own address: a re-save may not swap keys.
    for contact in wallet.core.contacts(wallet.network).unwrap() {
        wallet.core.remove_contact(contact.id).unwrap();
    }
    let other = match wallet.network {
        bramble_core::NetworkId::Sepolia => bramble_core::NetworkId::Mainnet,
        _ => bramble_core::NetworkId::Sepolia,
    };
    let own = wallet.core.nostr_public_key().unwrap();
    for (digit, network, key_x, nostr) in [
        (
            '7',
            other,
            cosigner.public_key_x.clone(),
            cosigner.nostr_public_key.clone(),
        ),
        (
            '4',
            wallet.network,
            cosigner.public_key_x.clone(),
            Some(own),
        ),
        (
            '5',
            wallet.network,
            Some("0x1234".into()),
            cosigner.nostr_public_key.clone(),
        ),
    ] {
        wallet
            .core
            .save_contact(
                network,
                "Not a recipient".into(),
                format!("0x{}", digit.to_string().repeat(63)),
                key_x,
                nostr,
            )
            .unwrap();
    }
    let error = wallet
        .core
        .share_multisig_intent(id.clone(), NOW)
        .err()
        .unwrap();
    assert_eq!(refusal(error), NO_CARD);

    wallet.core.lock();
    assert!(matches!(
        wallet.core.share_multisig_intent(id, NOW),
        Err(CoreError::Locked)
    ));
}

// Recipients are read from the intent's own snapshot, not the record's configuration: with the
// co-signer outside the snapshot, nobody qualifies though the record still lists them.
#[test]
fn recipients_come_from_the_intents_snapshot() {
    let (wallet, id) = holding_proposal();
    let mut intents = stored_intents(&wallet);
    // The record's signer set keeps the co-signer; the snapshot leaves them out.
    let cosigner = wallet.core.contacts(wallet.network).unwrap().remove(0);
    let cosigner = argent_signer_guid(cosigner.public_key_x.unwrap()).unwrap();
    let rest: Vec<String> = wallet
        .guids()
        .into_iter()
        .filter(|g| *g != cosigner)
        .collect();
    assert!(!rest.is_empty() && rest.len() < wallet.guids().len());
    intents[0]["configSnapshot"]["signerGuids"] = json!(rest);
    intents[0]["configSnapshot"]["threshold"] = json!(1);
    intents[0]["signatures"] = json!([]);
    intents[0]["state"] = json!("collecting");
    store_intents(&wallet, intents);
    let error = wallet.core.share_multisig_intent(id, NOW).err().unwrap();
    assert_eq!(refusal(error), NO_CARD);
}

// "This intent is too large for secure relay sharing", checked after the recipients.
#[test]
fn an_intent_over_32_kib_is_refused() {
    let (wallet, _) = holding_proposal();
    let target = format!("0x{}", "1".repeat(63));
    let felt = format!("0x{}", "2".repeat(63));
    // Two calls of 200 felts: inside `isArgentMultisigCalls`' 256 per call and 512 in all.
    let calldata: Vec<&str> = vec![felt.as_str(); 200];
    let call = (target.as_str(), "transfer", calldata.as_slice());
    let large = with_calls(&proposal_package(&wallet), &[call, call]);
    assert!(large.len() > 32_768);
    let package: Value = serde_json::from_str(&large).unwrap();
    let mut intent = package["intent"].clone();
    let id = intent["id"].as_str().unwrap().to_string();
    intent["summary"] = json!("Large call");
    store_intents(&wallet, vec![intent]);
    let error = wallet
        .core
        .share_multisig_intent(id.clone(), NOW)
        .err()
        .unwrap();
    assert_eq!(
        refusal(error),
        "This intent is too large for secure relay sharing. Copy the intent package instead"
    );

    for contact in wallet.core.contacts(wallet.network).unwrap() {
        wallet.core.remove_contact(contact.id).unwrap();
    }
    let error = wallet.core.share_multisig_intent(id, NOW).err().unwrap();
    assert_eq!(refusal(error), NO_CARD);
}
