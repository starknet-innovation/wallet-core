//! A multisig's proved private send or unshield against the extension's recorded relay rounds
//! (`tests/fixtures/extension-strk20-multisig.jsonl`): refresh and submit read the tip and the
//! pool's proof window with the extension's bodies, decide fresh or expired at the recorded
//! blocks, hand the write to the relay once, and refuse to send or refresh it again.
//!
//! The recorded proof is the generator's stand-in, whose facts bind no pool message, so the core
//! refuses to store it; each case runs over this wallet's own proof (`proved`) and replays the
//! recorded tip as the same distance past its proving block. The exact execute body and claim
//! slots over the recorded call are `wallet-core`'s `proof_relay_multisig_parity_tests`.

use super::multisig_key_tests::Pair;
use super::multisig_relay_tests::{card, proved, submit};
use super::multisig_spend_tests::{http, rpc, script, sign_both};
use super::*;
use crate::privacy::types::PrivacyReply;
use crate::{
    Strk20ProofError, Strk20ProofStep, Strk20RelaySubmission, Strk20SpendKind,
    Strk20SpendStep as Step,
};

const KINDS: [(Strk20SpendKind, &str); 2] = [
    (Strk20SpendKind::PrivateSend, "transfer"),
    (Strk20SpendKind::Unshield, "withdraw"),
];

fn case(name: &str) -> Value {
    include_str!("../../tests/fixtures/extension-strk20-multisig.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|line| line["case"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

/// The recorded proof's base block (proof fact 4), which the window is measured from.
fn recorded_block(relay: &Value) -> u64 {
    let base = relay["proof"]["proof_facts"][4].as_str().unwrap();
    u64::try_from(felt::parse(base).unwrap()).unwrap()
}

/// Answers one window read with its recorded exchange: the body we send must be the
/// extension's but for the id, and the tip keeps its distance from the proving block.
fn answer(step: Strk20ProofStep, exchange: &Value, shift: (u64, u64)) -> PrivacyReply {
    let Strk20ProofStep::Rpc { id, body, .. } = step else {
        panic!("expected a node read");
    };
    assert_eq!(exchange["to"], "node");
    let mut expected = exchange["body"].clone();
    expected["id"] = json!(id);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), expected);
    let result = &exchange["reply"]["result"];
    let (recorded, ours) = shift;
    match result.as_u64() {
        Some(tip) => rpc(id, json!(tip - recorded + ours)),
        None => rpc(id, result.clone()),
    }
}

/// Drives `advance` through the recorded window reads (the first two exchanges).
fn window<T>(
    exchanges: &Value,
    shift: (u64, u64),
    mut advance: impl FnMut(PrivacyReply) -> Option<Strk20ProofStep>,
    last: impl FnOnce(PrivacyReply) -> T,
) -> T {
    let reads = &exchanges.as_array().unwrap()[..2];
    let tip = advance(PrivacyReply::Start { now_ms: 0 }).expect("the tip read");
    let validity = advance(answer(tip, &reads[0], shift)).expect("the window read");
    last(answer(validity, &reads[1], shift))
}

fn proof_step(step: Result<Step, crate::Strk20SpendError>) -> Option<Strk20ProofStep> {
    match step.unwrap() {
        Step::Proof { step } => Some(step),
        _ => panic!("expected a read"),
    }
}

fn sender(pair: &Pair, id: &str) -> Arc<Strk20RelaySubmission> {
    submit(pair, id).unwrap()
}

fn refresh(pair: &Pair, id: &str) -> Result<Arc<crate::Strk20ProofRefresh>, CoreError> {
    let wallet = &pair.wallets[0];
    wallet
        .clone()
        .refresh_multisig_strk20(id.into(), pair.read_for(wallet))
}

#[test]
fn a_fresh_relay_is_kept_sent_once_and_never_refreshed_after() {
    for (kind, name) in KINDS {
        let ready = case(&format!("relay-ready-{name}"));
        let shift_from = recorded_block(&ready["relay"]);
        let pair = Pair::new();
        let (held, block) = proved(&pair, kind);
        let shift = (shift_from, block);

        // `relay-ready` (the window read once proved) and `refresh-fresh`: the same two reads,
        // and the proof is kept.
        let fresh = case(&format!("refresh-fresh-{name}"));
        assert_eq!(ready["response"]["phase"], "relay");
        assert_eq!(fresh["response"]["phase"], "fresh");
        for line in [&ready, &fresh] {
            let check = refresh(&pair, &held.id).unwrap();
            let kept = window(
                &line["exchanges"],
                shift,
                |reply| check.advance(reply).unwrap(),
                |reply| check.advance(reply),
            );
            assert!(matches!(kept, Ok(None)), "{name}");
            assert!(card(&pair).proof_ready);
        }

        // `submit-ready`: the same reads, then one execute; the relay's answer settles it.
        let sent = case(&format!("submit-ready-{name}"));
        let submission = sender(&pair, &held.id);
        let step = window(
            &sent["exchanges"],
            shift,
            |reply| proof_step(submission.advance(reply)),
            |reply| submission.advance(reply).unwrap(),
        );
        let Step::RelayExecute { id, body, .. } = step else {
            panic!("expected the relay write");
        };
        let execute = &sent["exchanges"][2];
        assert_eq!(execute["to"], "paymaster");
        let body: Value = serde_json::from_slice(&body).unwrap();
        let expected = &execute["body"];
        for field in ["jsonrpc", "method"] {
            assert_eq!(body[field], expected[field]);
        }
        assert_eq!(
            body["params"]["parameters"],
            expected["params"]["parameters"]
        );
        let (ours, theirs) = (
            &body["params"]["transaction"],
            &expected["params"]["transaction"],
        );
        assert_eq!(ours["type"], theirs["type"]);
        for field in ["selector", "to"] {
            assert_eq!(
                ours["apply_action"]["apply_actions_call"][field],
                theirs["apply_action"]["apply_actions_call"][field]
            );
        }
        let mut reply = execute["reply"].clone();
        reply["id"] = json!(id);
        let hash = sent["response"]["transactionHash"].as_str().unwrap();
        assert!(matches!(
            submission.advance(http(id, reply)).unwrap(),
            Step::Submitted { transaction_hash } if felt::parse(&transaction_hash) == felt::parse(hash)
        ));
        assert_eq!(sent["relayAfter"]["state"], "submitted");
        assert!(card(&pair).submitted);

        // `submit-again-refused`, `refresh-after-sent-refused`: both refuse before any read.
        for refused in ["submit-again-refused", "refresh-after-sent-refused"] {
            let line = case(&format!("{refused}-{name}"));
            assert!(line["response"]["error"].is_string());
            assert!(line.get("exchanges").is_none());
        }
        assert!(submit(&pair, &held.id).is_err());
        assert!(refresh(&pair, &held.id).is_err());
    }
}

#[test]
fn an_expired_proof_is_refused_before_any_write() {
    let expired = case("submit-proof-expired-refused");
    assert!(expired["response"]["error"].is_string());
    let shift_from = recorded_block(&expired["relay"]);
    assert_eq!(expired["block"], expired["exchanges"][0]["reply"]["result"]);

    let pair = Pair::new();
    let (held, block) = proved(&pair, Strk20SpendKind::PrivateSend);
    let submission = sender(&pair, &held.id);
    let refused = window(
        &expired["exchanges"],
        (shift_from, block),
        |reply| proof_step(submission.advance(reply)),
        |reply| submission.advance(reply),
    );
    assert!(matches!(
        refused,
        Err(crate::Strk20SpendError::ProofExpired)
    ));
    // Nothing reached the relay, and nothing is left to send.
    assert_eq!(expired["exchanges"].as_array().unwrap().len(), 2);
    assert!(!card(&pair).proof_ready);
    assert!(submit(&pair, &held.id).is_err());

    // `refresh-expired-reproves`: the same reads find the proof expired.
    let reproves = case("refresh-expired-reproves");
    let pair = Pair::new();
    let (held, block) = proved(&pair, Strk20SpendKind::PrivateSend);
    let check = refresh(&pair, &held.id).unwrap();
    let gone = window(
        &reproves["exchanges"],
        (shift_from, block),
        |reply| check.advance(reply).unwrap(),
        |reply| check.advance(reply),
    );
    assert!(matches!(gone, Err(Strk20ProofError::HeldProofExpired)));
    assert!(!card(&pair).proof_ready);
}

#[test]
fn a_collecting_callset_is_not_submitted() {
    let collecting = case("submit-collecting-refused");
    assert_eq!(collecting["relay"]["state"], "collecting");
    assert!(collecting["response"]["error"].is_string());

    let pair = Pair::new();
    let script = script(&pair);
    let session = script.open(Strk20SpendKind::PrivateSend);
    script.review(&session).unwrap();
    let held = script.hold(&session.confirm_multisig().unwrap());
    assert!(submit(&pair, &held.id).is_err());
    // Signed by both but not yet proved: still nothing to send.
    let ready = sign_both(&pair, &held);
    assert!(submit(&pair, &ready.id).is_err());
}
