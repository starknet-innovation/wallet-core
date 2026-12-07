//! A multisig's held STRK20 round against the extension's (`extension-strk20-multisig.jsonl`,
//! Bramble #1118): the pool-fee read and the relay quote byte for byte, the quoted fee frozen into
//! the held plan, the extension's quote refusals, and what resuming a held round does once its
//! plan, signer set or threshold changed.
//!
//! The extension's lines come from a stand-in compiler (`mobile-strk20-multisig-wallet.ts`), so a
//! compiled CallSet, its digest and the proving block are not compared here, only what the wallet
//! itself sends and keeps. Departures, each asserted as Rust's behaviour:
//! - `held-plan-fee-altered`: the extension relays a round whose stored plan no longer names the
//!   signed fee (the proof follows the signed calldata); Rust refuses to resume it.
//! - `held-signer-rotation-unobserved`: the extension refuses and keeps the held row while its own
//!   record has not seen the change; Rust compares the live read with the signed config only, so it
//!   drops the row (no proof yet) and refuses, as the extension does once the change is observed.
//! - the `*-dropped` lines: the extension's prepare drops the row and quotes afresh in one call;
//!   Rust drops and refuses, and the app prepares again.
//! - `relay-plan-live`, `held-plan-lapsed-dropped`: a plan's typed-data `authorization` is the
//!   deferred route (4c); Rust's plan has no such field and a stored one is unreadable, never live.
//! - `held-register-without-plan`: the extension reads the pool's fee twice before holding a
//!   registration; Rust holds it without that read (the route takes no fee).
//! - the extension's hold already carries the preparing owner's fragment; Rust's holds unsigned
//!   and the owner signs through `sign_multisig_strk20_callset`.
//! - quote refusals: the extension's two texts ("a fee outside the reviewed route", "an unexpected
//!   quote shape") are one `InvalidQuote` here.

use super::multisig_key_tests::Pair;
use super::multisig_spend_tests::{http, notes, rpc, script, sign_both, Script, STRK};
use super::*;
use crate::privacy::types::{PrivacyPurpose, PrivacyReply, PrivacyStep};
use crate::{
    Strk20CallSetKind, Strk20CallSetPreparation, Strk20CallSetReview,
    Strk20ProofPurpose as Purpose, Strk20ProofStep, Strk20SpendError, Strk20SpendKind,
    Strk20SpendReview, Strk20SpendSession, Strk20SpendStep as Step,
};

fn case(name: &str) -> Value {
    include_str!("../../tests/fixtures/extension-strk20-multisig.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|line| line["case"] == name)
        .unwrap_or_else(|| panic!("no line {name}"))
}

/// The recorded exchange sent to `to` with `method`.
fn exchange(line: &Value, method: &str) -> Value {
    line["exchanges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|exchange| exchange["body"]["method"] == method)
        .unwrap_or_else(|| panic!("no {method} in {}", line["case"]))
        .clone()
}

/// A JSON-RPC body without its `id`: the extension's ids are its own counters.
fn without_id(body: &[u8]) -> Value {
    let mut body: Value = serde_json::from_slice(body).unwrap();
    body.as_object_mut().unwrap().remove("id");
    body
}

/// The pool's fee as the extension's node answered it.
fn pool_fee(line: &Value) -> Value {
    exchange(line, "starknet_call")["reply"]["result"].clone()
}

/// Drives a spend review, answering the pool fee and the quote as `line` recorded them and
/// checking each body the wallet sends to them against the extension's.
fn review(
    script: &Script,
    session: &Strk20SpendSession,
    line: &Value,
) -> Result<Strk20SpendReview, Strk20SpendError> {
    let fee = exchange(line, "starknet_call");
    let quote = exchange(line, "paymaster_buildTransaction");
    // Both recorded requests are sent; a refusal comes only after the quote.
    let (reads, quoted) = (std::cell::Cell::new(0), std::cell::Cell::new(false));
    let fee_read = |id: u64, body: &str| {
        reads.set(reads.get() + 1);
        assert_eq!(
            without_id(body.as_bytes()),
            without_id(fee["body"].to_string().as_bytes())
        );
        rpc(id, fee["reply"]["result"].clone())
    };
    let mut step = session.advance(PrivacyReply::Start { now_ms: 0 })?;
    loop {
        let reply = match step {
            Step::BalanceRead {
                step: PrivacyStep::Rpc {
                    id, body, purpose, ..
                },
                ..
            } => match purpose {
                PrivacyPurpose::PoolFee => fee_read(id, &body),
                PrivacyPurpose::ChainId => rpc(id, json!("0x534e5f4d41494e")),
                PrivacyPurpose::PoolKey => rpc(id, json!([script.own_key])),
                _ => panic!("unexpected balance RPC"),
            },
            Step::BalanceRead {
                step: PrivacyStep::Post { id, purpose, .. },
                ..
            } => http(
                id,
                match purpose {
                    PrivacyPurpose::PreflightCheck => {
                        json!({"block_ref": 7000, "sender_registered": true})
                    }
                    PrivacyPurpose::IncomingState => balance(),
                    _ => panic!("unexpected balance POST"),
                },
            ),
            Step::Proof {
                step:
                    Strk20ProofStep::Rpc {
                        id, body, purpose, ..
                    },
            } => match purpose {
                Purpose::PoolFee => fee_read(id, &body),
                purpose => rpc(id, script.answer(purpose, &body)),
            },
            Step::RelayQuote { id, body, .. } => {
                quoted.set(true);
                assert_eq!(
                    without_id(&body),
                    without_id(quote["body"].to_string().as_bytes())
                );
                let mut reply = quote["reply"].clone();
                reply["id"] = json!(id);
                http(id, reply)
            }
            Step::Review { review } => {
                assert!(reads.get() > 0 && quoted.get());
                return Ok(review);
            }
            _ => panic!("unexpected review step"),
        };
        step = session
            .advance(reply)
            .inspect_err(|_| assert!(quoted.get(), "refused before the quote"))?;
    }
}

/// Drives a preparation to its durable `Held`; a registration finds its own key unregistered and
/// no channels. Holding never reads the pool fee: the extension's registration does, twice
/// (`held-register-without-plan`), and a relayed action's fee was frozen at review.
fn hold(
    script: &Script,
    preparation: &Strk20CallSetPreparation,
    register: bool,
) -> Strk20CallSetReview {
    let mut step = preparation
        .advance(PrivacyReply::Start { now_ms: 0 })
        .unwrap();
    loop {
        let reply = match step {
            Strk20ProofStep::Rpc {
                purpose: Purpose::PoolFee,
                ..
            } => panic!("a pool fee read while holding"),
            Strk20ProofStep::Rpc {
                id,
                purpose: Purpose::Registration,
                ..
            } if register => rpc(id, json!(["0x0"])),
            Strk20ProofStep::Rpc {
                id, body, purpose, ..
            } => rpc(id, script.answer(purpose, &body)),
            Strk20ProofStep::Post { id, purpose, .. } => http(
                id,
                match purpose {
                    Purpose::OutgoingState if register => json!({"block_ref": 7000,
                        "channels": [], "subchannels": [],
                        "cursor": {"channel_discovery_complete": true, "total_n_channels": 0}}),
                    Purpose::OutgoingState => script.outgoing(),
                    Purpose::IncomingState => balance(),
                    _ => panic!("unexpected proof POST"),
                },
            ),
            Strk20ProofStep::Held { review } => return review,
            _ => panic!("unexpected preparation step"),
        };
        step = preparation.advance(reply).unwrap();
    }
}

/// The extension's stand-in balance (100 STRK), enough for the 1 STRK action and the relay fee.
fn balance() -> Value {
    let mut notes = notes();
    notes["notes"][0]["amount"] = json!("100000000000000000000");
    notes
}

fn stored(pair: &Pair) -> Value {
    let file = pair.dirs[0].path().join(crate::privacy::callsets::FILE);
    serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap()
}

fn decimal(hex: &Value) -> String {
    u128::from_str_radix(hex.as_str().unwrap().trim_start_matches("0x"), 16)
        .unwrap()
        .to_string()
}

#[test]
fn a_send_or_unshield_quotes_as_the_extension_and_holds_its_fee_plan() {
    for (kind, callset, name) in [
        (
            Strk20SpendKind::PrivateSend,
            Strk20CallSetKind::Transfer,
            "held-transfer",
        ),
        (
            Strk20SpendKind::Unshield,
            Strk20CallSetKind::Withdraw,
            "held-withdraw",
        ),
    ] {
        let line = case(name);
        assert_eq!(line["response"]["phase"], "authorization");
        let pair = Pair::new();
        let script = script(&pair);
        let session = script.open(kind);
        let reviewed = review(&script, &session, &line).unwrap();
        let held = hold(&script, &session.confirm_multisig().unwrap(), false);

        // The extension's held row: its plan is the quote's fee withdrawal, live, relayed privately.
        let row = &line["heldRows"][0];
        let action = &row["plan"]["feeAction"];
        assert_eq!(
            (&row["plan"]["mode"], &action["type"]),
            (&json!("private-relay"), &json!("withdraw"))
        );
        assert_eq!(line["planLive"], json!([true]));
        let recipient =
            felt::canonical(&felt::parse(action["recipient"].as_str().unwrap()).unwrap());
        let amount = decimal(&action["amount"]);
        assert_eq!(action["token"], STRK);
        assert_eq!(
            (&reviewed.fee_recipient, &reviewed.fee_token_address),
            (&recipient, &STRK.to_string())
        );
        assert_eq!(
            (held.kind, held.threshold, held.fee_token_address.as_deref()),
            (
                callset,
                line["authorization"]["threshold"].as_u64().unwrap() as u32,
                Some(STRK)
            )
        );
        assert_eq!(
            (held.fee_amount.as_ref(), held.fee_recipient.as_ref()),
            (Some(&amount), Some(&recipient))
        );
        let rows = stored(&pair)["rows"].clone();
        assert_eq!(
            rows[0]["held"]["plan"],
            json!({"token": STRK, "recipient": recipient, "amount": amount})
        );

        // The authorization as published: the extension's fields, summary, call and key slot.
        let theirs = &line["proposal"]["content"]["authorization"];
        let ours = &rows[0]["authorization"];
        let keys = |value: &Value| {
            value
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(keys(ours), keys(theirs));
        assert_eq!(
            (&ours["summary"], &ours["state"]),
            (&theirs["summary"], &theirs["state"])
        );
        assert_eq!(ours["request"]["kind"], theirs["request"]["kind"]);
        assert_eq!(
            ours["calls"][0]["entrypoint"],
            theirs["calls"][0]["entrypoint"]
        );
        assert_eq!(
            ours["calls"][0]["calldata"][1],
            theirs["calls"][0]["calldata"][1]
        );
        assert_eq!(
            theirs["calls"][0]["calldata"][1],
            felt::canonical(&crate::strk20::MULTISIG_STRK20_REDACTED_FELT)
        );
    }
}

#[test]
fn a_registration_is_held_without_a_fee_plan() {
    let line = case("held-register-without-plan");
    assert_eq!(line["response"]["phase"], "authorization");
    assert!(line["heldRows"][0].get("plan").is_none());
    let methods: Vec<_> = line["exchanges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["body"]["method"])
        .collect();
    assert_eq!(
        methods,
        [&json!("starknet_call"); 2],
        "the extension reads the pool fee twice"
    );
    let pair = Pair::new();
    let script = script(&pair);
    pair.share();
    let sender = &pair.wallets[0];
    let preparation = sender
        .clone()
        .prepare_multisig_strk20_registration(pair.record.id.clone(), pair.read_for(sender))
        .unwrap();
    let held = hold(&script, &preparation, true);
    assert_eq!(
        (held.kind, held.fee_amount),
        (Strk20CallSetKind::Register, None)
    );
    assert!(stored(&pair)["rows"][0]["held"].get("plan").is_none());
}

#[test]
fn a_quote_outside_the_reviewed_route_is_refused() {
    for (name, text) in [
        ("quote-fee-altered", "a fee outside the reviewed route"),
        ("quote-fee-to-multisig", "a fee outside the reviewed route"),
        ("quote-typed-data-route", "an unexpected quote shape"),
        (
            "quote-apply-action-with-typed-data",
            "an unexpected quote shape",
        ),
    ] {
        let line = case(name);
        let error = line["response"]["error"].as_str().unwrap();
        assert!(
            error.ends_with(&format!("the relay returned {text}")),
            "{name}: {error}"
        );
        let pair = Pair::new();
        let mut line = line;
        // The extension's own multisig is the fee recipient it refuses; here it is the pair's.
        if name == "quote-fee-to-multisig" {
            let reply = &mut line["exchanges"][1]["reply"]["result"]["fee_action"]["recipient"];
            assert_eq!(*reply, case("parties")["multisig"]["address"]);
            *reply = json!(pair.record.address);
        }
        let script = script(&pair);
        let session = script.open(Strk20SpendKind::PrivateSend);
        assert!(
            matches!(
                review(&script, &session, &line),
                Err(Strk20SpendError::InvalidQuote)
            ),
            "{name}"
        );
        assert!(session.confirm_multisig().is_err(), "{name}");
    }
}

/// A CallSet both owners signed, held with its plan by the sender.
fn signed_round(pair: &Pair) -> Strk20CallSetReview {
    let line = case("held-transfer");
    let script = script(pair);
    let session = script.open(Strk20SpendKind::PrivateSend);
    review(&script, &session, &line).unwrap();
    let held = hold(&script, &session.confirm_multisig().unwrap(), false);
    sign_both(pair, &held);
    held
}

fn resume(pair: &Pair, id: &str, read: Arc<MultisigAuthorityRead>) -> Result<(), String> {
    pair.wallets[0]
        .clone()
        .resume_multisig_strk20_callset(id.into(), read)
        .map(|preparation| preparation.cancel())
        .map_err(|error| match error {
            CoreError::InvalidInput { reason } => reason,
            other => format!("{other:?}"),
        })
}

#[test]
fn a_held_plan_whose_fee_changed_is_not_resumed() {
    let line = case("held-plan-fee-altered");
    let signed = pool_fee(&case("held-transfer"))[0].clone();
    let amount = decimal(&signed).parse::<u128>().unwrap() * 2;
    assert_eq!(
        decimal(&line["changed"]["plan"]["feeAction"]["amount"]),
        amount.to_string()
    );
    // The extension still relays the signed fee: its relay call withdraws the original amount.
    assert_eq!(line["response"]["phase"], "relay");
    assert_eq!(line["relay"]["call"]["calldata"][8], signed);

    let pair = Pair::new();
    let held = signed_round(&pair);
    let file = pair.dirs[0].path().join(crate::privacy::callsets::FILE);
    let mut altered = stored(&pair);
    altered["rows"][0]["held"]["plan"]["amount"] = json!(amount.to_string());
    std::fs::write(&file, altered.to_string()).unwrap();
    assert_eq!(
        resume(&pair, &held.id, pair.read_for(&pair.wallets[0])),
        Err("STRK20 CallSet fee differs from the held quote".into())
    );
    assert_eq!(
        stored(&pair)["rows"][0]["held"]["plan"]["amount"],
        json!(amount.to_string())
    );
}

#[test]
fn a_changed_signer_set_or_threshold_drops_the_held_round() {
    let other =
        wallet_core::stark_public_key(&wallet_core::SecretFelt::new(wallet_core::Felt::from(3u64)))
            .unwrap();
    let other = argent_multisig::signer_guid_hex(&other).unwrap();
    for name in [
        "held-signer-rotation-unobserved",
        "held-signer-rotation-dropped",
        "held-threshold-change-dropped",
    ] {
        let line = case(name);
        let before = line["heldBefore"][0]["id"].clone();
        let after = line["heldAfter"][0]["id"].clone();
        if name.ends_with("unobserved") {
            assert_eq!(
                line["response"]["error"],
                "Argent multisig signer configuration changed on-chain"
            );
            assert_eq!(after, before);
        } else {
            // Dropped, then quoted and compiled afresh into a new round.
            assert_ne!(after, before);
            exchange(&line, "paymaster_buildTransaction");
        }

        let pair = Pair::new();
        let held = signed_round(&pair);
        let (threshold, guids) = if name.starts_with("held-threshold") {
            (1, pair.guids.clone())
        } else {
            (2, vec![pair.guids[0].clone(), other.clone()])
        };
        let sender = &pair.wallets[0];
        let read = sender
            .clone()
            .multisig_strk20_authority_read(pair.record.id.clone())
            .unwrap();
        finish_authority(&read, NetworkId::Mainnet, threshold, &guids);
        assert_eq!(
            resume(&pair, &held.id, read),
            Err("multisig signers changed; prepare the CallSet again".into()),
            "{name}"
        );
        assert!(stored(&pair)["rows"][0]["held"].is_null(), "{name}");
    }
}

#[test]
fn a_held_plan_never_carries_a_typed_data_authorization() {
    let line = case("relay-plan-live");
    let verdicts = line["verdicts"].as_array().unwrap();
    // Without an authorization a plan is live; Rust only ever holds such a plan.
    assert_eq!(
        (&verdicts[0]["name"], &verdicts[0]["live"]),
        (&json!("no-authorization"), &json!(true))
    );
    let lapsed = case("held-plan-lapsed-dropped");
    assert!(lapsed["changed"]["plan"].get("authorization").is_some());

    let pair = Pair::new();
    let held = signed_round(&pair);
    let file = pair.dirs[0].path().join(crate::privacy::callsets::FILE);
    let original = std::fs::read(&file).unwrap();
    for verdict in verdicts
        .iter()
        .filter(|verdict| verdict["plan"].get("authorization").is_some())
    {
        let mut altered: Value = serde_json::from_slice(&original).unwrap();
        altered["rows"][0]["held"]["plan"]["authorization"] =
            verdict["plan"]["authorization"].clone();
        std::fs::write(&file, altered.to_string()).unwrap();
        assert!(
            resume(&pair, &held.id, pair.read_for(&pair.wallets[0])).is_err(),
            "{}",
            verdict["name"]
        );
    }
    std::fs::write(&file, &original).unwrap();
    assert_eq!(
        resume(&pair, &held.id, pair.read_for(&pair.wallets[0])),
        Ok(())
    );
}
