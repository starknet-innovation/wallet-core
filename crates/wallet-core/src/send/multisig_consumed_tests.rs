use super::*;
use crate::send::multisig_stale::tests::stale;

/// A collecting intent (threshold 2, one signature) prepared at nonce 5.
fn short_open() -> SigningIntent {
    let intent = stale("0x5", "0xabc");
    SigningIntent {
        config_snapshot: crate::send::multisig_intent::ConfigSnapshot {
            threshold: 2,
            ..intent.config_snapshot.clone()
        },
        stale_reason: None,
        state: IntentState::Collecting,
        ..intent
    }
}

fn seen(status: TxStatus) -> SignedHash {
    SignedHash::Found { status, seen: true }
}

fn never() -> Prior {
    unreachable!("the log is read only for a not-found")
}

#[test]
fn only_an_open_or_short_unsettled_intent_past_its_nonce_is_asked_about() {
    let six = Felt::from(6u8);
    let five = Felt::from(5u8);
    let open = short_open();
    assert!(consumed(&open, &six));
    assert!(!consumed(&open, &five), "the nonce is still current");
    let short_stale = SigningIntent {
        state: IntentState::Stale,
        ..open.clone()
    };
    assert!(consumed(&short_stale, &six));
    let settled = SigningIntent {
        stale_outcome: Some(StaleOutcome::Rejected),
        ..short_stale
    };
    assert!(!consumed(&settled, &six));
    // Fully signed and stale: `recover_stale`'s.
    assert!(!consumed(&stale("0x5", "0xabc"), &six));
    let bad_nonce = SigningIntent {
        prepared: crate::send::multisig_invoke::PreparedInvoke {
            nonce: "nonce".into(),
            ..open.prepared.clone()
        },
        ..open
    };
    assert!(!consumed(&bad_nonce, &six));
}

#[test]
fn a_seen_acceptance_or_flight_records_it_submitted_and_journaled() {
    let open = SigningIntent {
        not_found_count: Some(2),
        ..short_open()
    };
    for status in [
        TxStatus::Accepted,
        TxStatus::Pending,
        TxStatus::Preconfirmed,
    ] {
        let settled = settle_consumed(&open, seen(status), never);
        assert!(settled.journal);
        let stored = settled.store.unwrap();
        assert_eq!(stored.state, IntentState::Submitted);
        assert_eq!(stored.broadcast_transaction_hash.as_deref(), Some("0xabc"));
        assert_eq!(stored.not_found_count, None);
        assert_eq!(stored.signatures.len(), 1, "the co-signer's are not here");
    }
    // A short stale one sheds its reason.
    let short_stale = SigningIntent {
        stale_reason: Some(StaleReason::Fee),
        state: IntentState::Stale,
        ..short_open()
    };
    let stored = settle_consumed(&short_stale, seen(TxStatus::Accepted), never).store;
    assert_eq!(stored.unwrap().stale_reason, None);
}

#[test]
fn nothing_settles_on_a_failed_read_an_odd_answer_or_an_unread_log() {
    let open = short_open();
    let odd = SignedHash::Found {
        status: TxStatus::Accepted,
        seen: false,
    };
    for chain in [SignedHash::Unknown, odd] {
        assert_eq!(
            settle_consumed(&open, chain, never),
            Consumed {
                store: None,
                journal: false
            }
        );
    }
    let unread = settle_consumed(&open, SignedHash::Absent, || Prior::Unread);
    assert_eq!(unread.store, None);
}

#[test]
fn the_third_miss_marks_it_stale_and_a_row_can_answer_for_the_node() {
    let mut intent = short_open();
    for misses in 1..=2 {
        intent = settle_consumed(&intent, SignedHash::Absent, || Prior::Other)
            .store
            .unwrap();
        assert_eq!(
            (intent.state, intent.not_found_count),
            (IntentState::Collecting, Some(misses))
        );
    }
    let third = settle_consumed(&intent, SignedHash::Absent, || Prior::Other);
    let stale = third.store.unwrap();
    assert_eq!(
        (stale.state, stale.stale_reason, stale.not_found_count),
        (IntentState::Stale, Some(StaleReason::Nonce), None)
    );
    // A stale one is never counted.
    assert_eq!(
        settle_consumed(&stale, SignedHash::Absent, || Prior::Other).store,
        None
    );
    // An accepted row is the sighting; it is already in the log, so not journaled.
    let accepted = settle_consumed(&short_open(), SignedHash::Absent, || Prior::Accepted);
    assert!(!accepted.journal);
    assert_eq!(accepted.store.unwrap().state, IntentState::Submitted);
    let reverted = settle_consumed(&short_open(), SignedHash::Absent, || Prior::Reverted);
    assert_eq!(
        reverted.store.unwrap().stale_outcome,
        Some(StaleOutcome::Reverted)
    );
}

#[test]
fn a_refusal_settles_a_short_set_and_leaves_a_full_one_to_recovery() {
    let open = short_open();
    let rejected = settle_consumed(&open, seen(TxStatus::Rejected), never);
    assert!(!rejected.journal);
    let stored = rejected.store.unwrap();
    assert_eq!(
        (stored.state, stored.stale_reason, stored.stale_outcome),
        (
            IntentState::Stale,
            Some(StaleReason::Nonce),
            Some(StaleOutcome::Rejected)
        )
    );
    let reverted = settle_consumed(&open, seen(TxStatus::Reverted), never);
    assert!(reverted.journal, "on chain with its fee paid");
    assert_eq!(
        reverted.store.unwrap().stale_outcome,
        Some(StaleOutcome::Reverted)
    );
    // A recorded `Config` reason stays.
    let config = SigningIntent {
        stale_reason: Some(StaleReason::Config),
        state: IntentState::Stale,
        ..open
    };
    let kept = settle_consumed(&config, seen(TxStatus::Rejected), never).store;
    assert_eq!(kept.unwrap().stale_reason, Some(StaleReason::Config));
    // Fully signed: only marked stale, so `recover_stale` gives it the richer outcome.
    let ready = SigningIntent {
        stale_reason: None,
        state: IntentState::Ready,
        ..stale("0x5", "0xabc")
    };
    let full = settle_consumed(&ready, seen(TxStatus::Reverted), never);
    assert!(!full.journal);
    let stored = full.store.unwrap();
    assert_eq!(
        (stored.state, stored.stale_reason, stored.stale_outcome),
        (IntentState::Stale, Some(StaleReason::Nonce), None)
    );
    // Already stale for its nonce: nothing to write.
    assert_eq!(
        settle_consumed(&stored, seen(TxStatus::Reverted), never).store,
        None
    );
}

/// Bramble `61268404e`: a short stale intent recorded `RejectedNonceUnused` claims nothing else was
/// sent at its nonce; once the nonce moves it is read again, and a rejection records `Rejected`.
#[test]
fn a_partial_rejection_recorded_at_an_unused_nonce_becomes_rejected_once_it_moves() {
    let unused = SigningIntent {
        state: IntentState::Stale,
        stale_reason: Some(StaleReason::Fee),
        stale_outcome: Some(StaleOutcome::RejectedNonceUnused),
        ..short_open()
    };
    assert!(consumed(&unused, &Felt::from(8u8)));
    assert!(
        !consumed(&unused, &Felt::from(5u8)),
        "the nonce is still unused"
    );
    let settled = settle_consumed(&unused, seen(TxStatus::Rejected), never);
    let stored = settled.store.unwrap();
    assert_eq!(
        (stored.state, stored.stale_reason, stored.stale_outcome),
        (
            IntentState::Stale,
            Some(StaleReason::Nonce),
            Some(StaleOutcome::Rejected)
        )
    );
}
