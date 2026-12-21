//! A multisig's proved send or unshield relayed once: the window check, the journal before
//! handoff, an expired proof forgotten, and an unknown outcome held until "Unlock anyway". Also
//! the cards' `offer` and `refresh`, and refreshing a relay proof.

use super::multisig_key_tests::Pair;
use super::multisig_spend_tests::{http, rpc, script, sign_both, FEE_RECIPIENT, RECIPIENT, STRK};
use super::*;
use crate::privacy::types::PrivacyReply;
use crate::{
    Strk20CallSetOffer as Offer, Strk20CallSetReview, Strk20ProofError,
    Strk20ProofPurpose as Purpose, Strk20ProofStep, Strk20RelaySubmission, Strk20SpendKind,
    Strk20SpendStep as Step,
};
use starknet_types_core::hash::{Poseidon, StarkHash};
use wallet_core::Felt;

const HASH: &str = "0x123abc";

/// A CallSet both owners signed, with a stored proof of `[slot, fee, unshield?]` at its block.
pub(super) fn proved(pair: &Pair, kind: Strk20SpendKind) -> (Strk20CallSetReview, u64) {
    let script = script(pair);
    let session = script.open(kind);
    script.review(&session).unwrap();
    let held = script.hold(&session.confirm_multisig().unwrap());
    sign_both(pair, &held);

    let dir = pair.dirs[0].path();
    let file = dir.join(crate::privacy::callsets::FILE);
    let mut store: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let block = store["rows"][0]["held"]["proving_block"].as_u64().unwrap();
    store["rows"][0]["held"]["proved"] = json!(true);
    std::fs::write(&file, store.to_string()).unwrap();

    let f = |value: &str| felt::parse(value).unwrap();
    let mut actions = vec![Felt::ZERO, f("0x1234"), Felt::ONE, Felt::ONE];
    actions.extend([Felt::THREE, f(FEE_RECIPIENT), f(STRK), Felt::from(42u64)]);
    if kind == Strk20SpendKind::Unshield {
        actions.extend([Felt::THREE, f(RECIPIENT), f(STRK), Felt::from(5u64)]);
    }
    let count = if kind == Strk20SpendKind::Unshield {
        3u64
    } else {
        2
    };
    let actions: Vec<_> = std::iter::once(Felt::from(count)).chain(actions).collect();
    let output: Vec<_> = std::iter::once(Felt::ZERO).chain(actions.clone()).collect();
    let calldata: Vec<_> = actions.into_iter().chain([Felt::ONE]).collect();
    let pool = crate::privacy::config::route_for(NetworkId::Mainnet)
        .unwrap()
        .pool;
    let message: Vec<_> = [pool, Felt::ZERO, Felt::from(output.len())]
        .into_iter()
        .chain(output.iter().copied())
        .collect();
    let facts = [
        "0x50524f4f4632",
        "0x5649525455414c5f534e4f53",
        "0x1",
        "0x5649525455414c5f534e4f5330",
    ]
    .map(f)
    .into_iter()
    .chain([Felt::from(block), Felt::ONE, Felt::ONE, Felt::ONE])
    .chain([Poseidon::hash_array(&message)])
    .collect::<Vec<_>>();
    let canonical = |values: &[Felt]| values.iter().map(felt::canonical).collect::<Vec<_>>();
    let hash = held.id.rsplit(':').next().unwrap();
    std::fs::write(
        dir.join(format!("strk20-callset-proof-{hash}.json")),
        json!({
            "id": held.id, "proving_block": block, "calldata": canonical(&calldata),
            "data": "cHJvb2Y=", "output": canonical(&output), "facts": canonical(&facts),
            "next": "accountApproval",
        })
        .to_string(),
    )
    .unwrap();
    (held, block)
}

pub(super) fn submit(pair: &Pair, id: &str) -> Result<Arc<Strk20RelaySubmission>, CoreError> {
    let sender = &pair.wallets[0];
    sender
        .clone()
        .submit_multisig_strk20_relay(id.into(), pair.read_for(sender), NOW)
}

/// Answers the tip and window reads; returns the step after them.
fn checked(submission: &Strk20RelaySubmission, tip: u64, validity: u64) -> Result<Step, Error> {
    let mut step = submission.advance(PrivacyReply::Start { now_ms: 0 })?;
    loop {
        let Step::Proof {
            step: Strk20ProofStep::Rpc { id, purpose, .. },
        } = step
        else {
            return Ok(step);
        };
        let result = match purpose {
            Purpose::BlockNumber => json!(tip),
            Purpose::ProofValidity => json!([felt::canonical(&Felt::from(validity))]),
            _ => panic!("unexpected relay read"),
        };
        step = submission.advance(rpc(id, result))?;
    }
}

type Error = crate::Strk20SpendError;

/// The typed refusal while a write in this scope is live: the host must not offer unlock.
pub(super) fn in_flight(result: &Result<(), CoreError>) -> bool {
    matches!(result, Err(CoreError::Strk20PriorWriteInFlight { reason }) if reason.starts_with("an earlier private transaction"))
}

/// The typed refusal of a journaled earlier write: the host offers "Unlock anyway".
pub(super) fn unresolved(result: &Result<(), CoreError>) -> bool {
    matches!(result, Err(CoreError::Strk20PriorWriteUnresolved { reason }) if reason.starts_with("an earlier private transaction"))
}

pub(super) fn card(pair: &Pair) -> Strk20CallSetReview {
    let sender = &pair.wallets[0];
    sender
        .multisig_strk20_callsets(pair.record.id.clone(), pair.read_for(sender))
        .unwrap()
        .remove(0)
}

#[test]
fn a_proved_multisig_spend_is_journaled_relayed_once_and_recorded() {
    for kind in [Strk20SpendKind::PrivateSend, Strk20SpendKind::Unshield] {
        let pair = Pair::new();
        let (held, block) = proved(&pair, kind);
        let submission = submit(&pair, &held.id).unwrap();
        // One live claim per scope: a second submission, or a new CallSet, waits for the first.
        assert!(in_flight(&submit(&pair, &held.id).map(drop)));
        let sender = pair.wallets[0].clone();
        let prepare = sender.prepare_multisig_strk20_registration(
            pair.record.id.clone(),
            pair.read_for(&pair.wallets[0]),
        );
        assert!(in_flight(&prepare.map(drop)));
        let Step::RelayExecute { body, .. } = checked(&submission, block + 1, 10).unwrap() else {
            panic!("expected the relay write");
        };
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["method"], "paymaster_executeTransaction");
        // Journaled before handoff: nothing else may write in this scope now.
        drop(submission);
        assert!(unresolved(&submit(&pair, &held.id).map(drop)));

        let pair = Pair::new();
        let (held, block) = proved(&pair, kind);
        let submission = submit(&pair, &held.id).unwrap();
        let Step::RelayExecute { id: write, .. } = checked(&submission, block + 1, 10).unwrap()
        else {
            panic!("expected the relay write");
        };
        let reply = json!({"jsonrpc": "2.0", "id": write, "result": {"transaction_hash": HASH}});
        assert!(matches!(
            submission.advance(http(write, reply)).unwrap(),
            Step::Submitted { transaction_hash } if felt::parse(&transaction_hash) == felt::parse(HASH)
        ));
        assert!(submission
            .advance(PrivacyReply::Start { now_ms: 0 })
            .is_err());
        assert!(card(&pair).submitted);
        assert!(submit(&pair, &held.id).is_err());
    }
}

#[test]
fn an_expired_proof_is_forgotten_before_any_write() {
    let pair = Pair::new();
    let (held, block) = proved(&pair, Strk20SpendKind::PrivateSend);
    let submission = submit(&pair, &held.id).unwrap();
    assert!(matches!(
        checked(&submission, block + 11, 10),
        Err(Error::ProofExpired)
    ));
    let card = card(&pair);
    assert!(!card.prepared_here && !card.proof_ready);
    assert!(submit(&pair, &held.id).is_err());
    // Nothing was journaled, so a fresh preparation is not blocked.
    assert!(!pair.wallets[0]
        .unlock_multisig_strk20_pending_write(pair.record.id.clone())
        .unwrap());
}

#[test]
fn a_lost_reply_holds_the_journal_until_unlock_anyway() {
    let pair = Pair::new();
    let (held, block) = proved(&pair, Strk20SpendKind::Unshield);
    let submission = submit(&pair, &held.id).unwrap();
    let Step::RelayExecute { id, .. } = checked(&submission, block + 1, 10).unwrap() else {
        panic!("expected the relay write");
    };
    // A live relay refuses "Unlock anyway".
    let unlock = pair.wallets[0].unlock_multisig_strk20_pending_write(pair.record.id.clone());
    assert!(in_flight(&unlock.map(drop)));
    assert!(matches!(
        submission
            .advance(PrivacyReply::TransportFailure { id, now_ms: 0 })
            .unwrap(),
        Step::OutcomeUnknown
    ));
    assert!(!card(&pair).submitted);
    assert!(unresolved(&submit(&pair, &held.id).map(drop)));
    assert!(pair.wallets[0]
        .unlock_multisig_strk20_pending_write(pair.record.id.clone())
        .unwrap());
    // The person accepted that the earlier write may land; this proof may be tried again.
    let again = submit(&pair, &held.id).unwrap();
    assert!(matches!(
        checked(&again, block + 1, 10).unwrap(),
        Step::RelayExecute { .. }
    ));
}

#[test]
fn a_tampered_held_fee_or_unproved_row_is_not_submitted() {
    let pair = Pair::new();
    let (held, _) = proved(&pair, Strk20SpendKind::PrivateSend);
    let file = pair.dirs[0].path().join(crate::privacy::callsets::FILE);
    let original = std::fs::read(&file).unwrap();
    let mut altered: Value = serde_json::from_slice(&original).unwrap();
    altered["rows"][0]["held"]["plan"]["amount"] = json!("41");
    std::fs::write(&file, altered.to_string()).unwrap();
    assert!(submit(&pair, &held.id).is_err());
    altered["rows"][0]["held"]["plan"]["amount"] = json!("42");
    altered["rows"][0]["held"]["proved"] = json!(false);
    std::fs::write(&file, altered.to_string()).unwrap();
    assert!(submit(&pair, &held.id).is_err());
    std::fs::write(&file, &original).unwrap();
    submit(&pair, &held.id).unwrap();
}

/// Answers a refresh's reads: `None` when the proof can still be sent.
fn refreshed(pair: &Pair, id: &str, tip: u64, validity: u64) -> Result<(), Strk20ProofError> {
    let sender = &pair.wallets[0];
    let refresh = sender
        .clone()
        .refresh_multisig_strk20(id.into(), pair.read_for(sender))
        .map_err(|_| Strk20ProofError::Refused)?;
    let mut step = refresh.advance(PrivacyReply::Start { now_ms: 0 })?;
    while let Some(Strk20ProofStep::Rpc { id, purpose, .. }) = step {
        let result = match purpose {
            Purpose::BlockNumber => json!(tip),
            Purpose::ProofValidity => json!([felt::canonical(&Felt::from(validity))]),
            _ => panic!("unexpected refresh read"),
        };
        step = refresh.advance(rpc(id, result))?;
    }
    assert!(step.is_none());
    Ok(())
}

#[test]
fn cards_offer_sign_share_then_send_for_the_proving_wallet() {
    let pair = Pair::new();
    let script = script(&pair);
    let session = script.open(Strk20SpendKind::PrivateSend);
    script.review(&session).unwrap();
    let held = script.hold(&session.confirm_multisig().unwrap());
    assert_eq!((held.offer, held.refresh), (Offer::Sign, false));
    let before_co_owner_signed = sign_both(&pair, &held);
    assert_eq!(before_co_owner_signed.offer, Offer::Sign);
    let ready = card(&pair);
    assert_eq!((ready.offer, ready.refresh), (Offer::Share, false));

    let pair = Pair::new();
    let (held, _) = proved(&pair, Strk20SpendKind::Unshield);
    let relay = card(&pair);
    assert_eq!(
        (relay.id, relay.offer, relay.refresh),
        (held.id, Offer::Send, true)
    );
}

#[test]
fn refresh_keeps_a_fresh_proof_and_forgets_an_expired_one() {
    let pair = Pair::new();
    let (held, block) = proved(&pair, Strk20SpendKind::PrivateSend);
    refreshed(&pair, &held.id, block + 1, 10).unwrap();
    assert!(card(&pair).proof_ready);
    // A relay in flight holds the scope, and its proof is not dropped under it.
    let submission = submit(&pair, &held.id).unwrap();
    assert!(refreshed(&pair, &held.id, block + 11, 10).is_err());
    drop(submission);
    assert!(card(&pair).proof_ready);
    assert!(matches!(
        refreshed(&pair, &held.id, block + 11, 10),
        Err(Strk20ProofError::HeldProofExpired)
    ));
    let gone = card(&pair);
    assert!(!gone.proof_ready && !gone.prepared_here && !gone.refresh);
    assert!(refreshed(&pair, &held.id, block + 1, 10).is_err());

    // Once the relay accepted the proof, expiry never repeats the action.
    let pair = Pair::new();
    let (held, block) = proved(&pair, Strk20SpendKind::PrivateSend);
    let submission = submit(&pair, &held.id).unwrap();
    let Step::RelayExecute { id, .. } = checked(&submission, block + 1, 10).unwrap() else {
        panic!("expected the relay write");
    };
    let reply = json!({"jsonrpc": "2.0", "id": id, "result": {"transaction_hash": HASH}});
    submission.advance(http(id, reply)).unwrap();
    assert!(refreshed(&pair, &held.id, block + 11, 10).is_err());
    assert!(card(&pair).proof_ready);
}

#[test]
fn a_ledger_co_owner_is_offered_share_not_sign() {
    let pair = Pair::with_ledger_recipient(true);
    let script = script(&pair);
    let session = script.open(Strk20SpendKind::PrivateSend);
    script.review(&session).unwrap();
    let held = script.hold(&session.confirm_multisig().unwrap());
    let [sender, co_owner] = &pair.wallets;
    let signer = sender
        .account_records(NetworkId::Mainnet)
        .unwrap()
        .remove(0)
        .id;
    sender
        .sign_multisig_strk20_callset(held.id.clone(), signer, pair.read_for(sender))
        .unwrap();
    let shared = sender
        .share_multisig_strk20_callset(held.id.clone(), pair.read_for(sender), NOW)
        .unwrap();
    let wrap: Value = serde_json::from_str(&shared.events()[0]).unwrap();
    assert_eq!(
        pair.sync(1, &[&pair.share(), &wrap], &pair.guids).received,
        2
    );
    // Its only signer is a Ledger account, which signs a CallSet only on its device.
    let card = co_owner
        .multisig_strk20_callsets(pair.record.id.clone(), pair.read_for(co_owner))
        .unwrap()
        .remove(0);
    assert_eq!((card.signed, card.offer), (1, Offer::Share));
}

/// The extension's `hasLiveRelay`: a proved send this wallet has not relayed is the only copy of
/// its proof, so removing the multisig waits for it; once the relay accepts it, it no longer does.
#[test]
fn a_live_relay_blocks_removing_the_multisig() {
    let pair = Pair::new();
    proved(&pair, Strk20SpendKind::PrivateSend);
    let sender = &pair.wallets[0];
    let id = pair.record.id.clone();
    assert!(matches!(
        sender.remove_multisig(id.clone(), true),
        Err(CoreError::InvalidInput { reason }) if reason == crate::ffi_multisig_remove::REMOVAL_BLOCKED
    ));
    let file = pair.dirs[0].path().join(crate::privacy::callsets::FILE);
    let mut store: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    store["rows"][0]["held"]["submitted"] = json!(true);
    std::fs::write(&file, store.to_string()).unwrap();
    sender.remove_multisig(id, true).unwrap();
}
