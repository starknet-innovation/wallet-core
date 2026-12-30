//! The gasless export's journal (`recordRequiredRelaySignature`) and its execute repeats: the row
//! filed before the execute is posted, what a lost answer leaves, a row that cannot be stored,
//! the pause before a repeat, and the row removed once it is certain the relay never had it.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::common::dapp::relay_rows;
use crate::gasless_export_support;

use std::sync::Arc;

use bramble_core::{
    activity_needs_observation, GaslessFee, GaslessFeeError, GaslessSubmitStep, HttpOutcome,
    NetworkId, PriceView, SendStep, StepReply, WalletCore,
};
use gasless_export_support::*;
use serde_json::json;
use starknet_wallet_core::{felt, kms};

fn lost() -> HttpOutcome {
    HttpOutcome {
        status: 502,
        retry_after: None,
        body: None,
        timed_out: false,
    }
}

// `recordRequiredRelaySignature`: the row is filed before the execute is posted, so a lost
// answer leaves it pending, unobserved, and guarding a second signature until its deadline.
#[test]
fn a_lost_execute_leaves_a_pending_journal_row_that_guards_a_second_signature() {
    let (dir, core) = wallet();
    let plan = transfer(&core, ACCOUNT_1, "0");
    let (fee, offer) = offered(&plan);
    post(fee.choose(offer, Some(prices()), NOW).unwrap());
    let typed = typed_data(AMOUNT, "0x3e8");
    post(fee.accept_submit_reply(built(&typed), NOW).unwrap());
    let rows = core.activity(account_id(&core)).unwrap();
    assert_eq!(rows.len(), 1, "filed before the execute was handed out");
    assert!(matches!(
        fee.accept_submit_reply(lost(), NOW),
        Err(GaslessFeeError::Lost { .. })
    ));
    let rows = core.activity(account_id(&core)).unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    let hash = kms::typed_data_message_hash(&typed.to_string(), &address(&core)).unwrap();
    assert_eq!(row.hash, felt::canonical(&hash));
    assert_eq!(row.status, bramble_core::TxStatus::Pending);
    assert_eq!(
        row.user_fee.as_ref().map(|fee| fee.amount.as_str()),
        Some("1000")
    );
    let relay = row.relay.as_ref().unwrap();
    assert_eq!(
        (relay.nonce.as_str(), relay.execute_before),
        ("0x5", NOW_S + 600)
    );
    assert!(!activity_needs_observation(row.clone(), NOW));
    // The relay log has it too, written first: the site is Bramble, the fee the one signed.
    let relay_rows = relay_rows(dir.path());
    assert_eq!(relay_rows.len(), 1);
    let relayed = &relay_rows[0];
    assert_eq!(relayed["messageHash"], row.hash.as_str());
    assert_eq!(relayed["origin"], "Bramble");
    assert_eq!(relayed["nonce"], "0x5");
    assert_eq!(relayed["executeBefore"], NOW_S + 600);
    assert_eq!(relayed["signedAt"], NOW);
    assert_eq!(relayed["status"], "signed");
    assert_eq!(relayed["userFee"]["amount"], "1000");
    // Re-preparing the same send offers no second gasless signature until the first lapses.
    let again = transfer(&core, ACCOUNT_1, "0");
    assert!(again
        .clone()
        .gasless_offers(Some(prices()), balances(), NOW)
        .is_none());
    let lapsed = (NOW_S + 600) * 1000;
    let fresh = PriceView {
        as_of_ms: Some(lapsed as f64),
        ..prices()
    };
    assert!(again
        .gasless_offers(Some(fresh), balances(), lapsed)
        .is_some());
}

// INVOKE_NOT_JOURNALED: a row that cannot be stored means no execute is handed out.
#[cfg(unix)]
#[test]
fn an_execute_that_cannot_be_journaled_is_never_posted() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, core) = wallet();
    let plan = transfer(&core, ACCOUNT_1, "0");
    let (fee, offer) = offered(&plan);
    post(fee.choose(offer, Some(prices()), NOW).unwrap());
    let read_only = std::fs::Permissions::from_mode(0o555);
    std::fs::set_permissions(dir.path(), read_only).unwrap();
    let typed = typed_data(AMOUNT, "0x3e8");
    let refused = fee.accept_submit_reply(built(&typed), NOW);
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        refused,
        Err(GaslessFeeError::Refused {
            reason: "The transaction could not be recorded before sending. Nothing was submitted — try again.".into(),
            retryable: false
        })
    );
    assert!(core.activity(account_id(&core)).unwrap().is_empty());
    assert!(relay_rows(dir.path()).is_empty());
    assert_eq!(
        fee.accept_submit_reply(lost(), NOW),
        Err(GaslessFeeError::NotFound)
    );
}

// The relay row is required and comes first: when it alone cannot be stored, no activity row is
// filed and no execute is handed out.
#[test]
fn an_execute_whose_relay_row_cannot_be_stored_is_never_posted() {
    let (dir, core) = wallet();
    let plan = transfer(&core, ACCOUNT_1, "0");
    let (fee, offer) = offered(&plan);
    post(fee.choose(offer, Some(prices()), NOW).unwrap());
    std::fs::create_dir(dir.path().join("relay-signatures.v1.json")).unwrap();
    let typed = typed_data(AMOUNT, "0x3e8");
    assert!(matches!(
        fee.accept_submit_reply(built(&typed), NOW),
        Err(GaslessFeeError::Refused {
            retryable: false,
            ..
        })
    ));
    assert!(core.activity(account_id(&core)).unwrap().is_empty());
}

// The offers stand for the review they were made for: a re-estimate replaces it.
#[test]
fn offers_from_an_earlier_review_are_not_chosen_after_a_re_estimate() {
    let (_dir, core) = wallet();
    let mut node = Node::new(NetworkId::Mainnet, true);
    let plan = transfer_on(&core, ACCOUNT_1, "0", &mut node);
    let (fee, offer) = offered(&plan);
    node.invoke_estimate["l2_gas_consumed"] = json!("0x2468a0");
    let first = plan.advance(StepReply::RetryEstimate).unwrap();
    assert_eq!(
        run_until(&plan, &core, &mut node, first, never),
        SendStep::Review
    );
    assert_eq!(
        fee.choose(offer, Some(prices()), NOW),
        Err(GaslessFeeError::NotFound)
    );
    // The plan was left as it was: the new review is still the person's to confirm.
    assert!(plan.current_review().is_some());
    assert!(plan
        .clone()
        .gasless_offers(Some(prices()), balances(), NOW)
        .is_some());
}

// `postGasless`: an execute whose screening was unavailable is posted again after a pause, and
// only if the wallet is still unlocked when the pause ends.
#[test]
fn an_execute_repeat_waits_and_is_refused_if_the_wallet_locked_meanwhile() {
    let unavailable = || HttpOutcome {
        status: 503,
        retry_after: None,
        body: Some(br#"{"error":"screening_unavailable"}"#.to_vec()),
        timed_out: false,
    };
    for lock in [false, true] {
        let (_dir, core) = wallet();
        let plan = transfer(&core, ACCOUNT_1, "0");
        let (fee, offer) = offered(&plan);
        post(fee.choose(offer, Some(prices()), NOW).unwrap());
        assert_eq!(fee.resume(), Err(GaslessFeeError::NotFound));
        let typed = typed_data(AMOUNT, "0x3e8");
        let execute = post(fee.accept_submit_reply(built(&typed), NOW).unwrap());
        assert_eq!(
            fee.accept_submit_reply(unavailable(), NOW),
            Ok(GaslessSubmitStep::Wait { delay_ms: 250 })
        );
        if lock {
            core.lock();
            assert_eq!(fee.resume(), Err(GaslessFeeError::Locked));
            assert_eq!(fee.resume(), Err(GaslessFeeError::NotFound));
        } else {
            assert_eq!(post(fee.resume().unwrap()), execute, "the same signed body");
        }
    }
}

/// The gateway's own `{"error": code}` answer.
fn gateway(status: u16, code: &str) -> HttpOutcome {
    HttpOutcome {
        status,
        retry_after: None,
        body: Some(json!({ "error": code }).to_string().into_bytes()),
        timed_out: false,
    }
}

/// A send whose execute was just handed out, its row journaled.
fn executing(core: &Arc<WalletCore>) -> Arc<GaslessFee> {
    let (fee, offer) = offered(&transfer(core, ACCOUNT_1, "0"));
    post(fee.choose(offer, Some(prices()), NOW).unwrap());
    let typed = typed_data(AMOUNT, "0x3e8");
    let execute = post(fee.accept_submit_reply(built(&typed), NOW).unwrap());
    assert_eq!(method(&execute), "paymaster_executeTransaction");
    assert_eq!(core.activity(account_id(core)).unwrap().len(), 1);
    fee
}

/// Whether the send's row is kept, which must also be whether a new plan is refused gasless fees.
/// The relay log keeps the signature either way: its nonce can still be read on chain.
fn row_kept(dir: &tempfile::TempDir, core: &Arc<WalletCore>) -> bool {
    let kept = !core.activity(account_id(core)).unwrap().is_empty();
    let offers = transfer(core, ACCOUNT_1, "0").gasless_offers(Some(prices()), balances(), NOW);
    assert_eq!(offers.is_none(), kept, "the row is the guard");
    assert_eq!(relay_rows(dir.path()).len(), 1);
    kept
}

#[test]
fn an_execute_refused_before_the_relay_leaves_no_row_and_offers_gasless_again() {
    let (dir, core) = wallet();
    let fee = executing(&core);
    assert!(matches!(
        fee.accept_submit_reply(gateway(403, "address_not_allowed"), NOW),
        Err(GaslessFeeError::Refused { .. })
    ));
    assert!(!row_kept(&dir, &core));
}

#[test]
fn an_execute_never_screened_leaves_no_row_once_its_repeats_are_spent() {
    let (dir, core) = wallet();
    let fee = executing(&core);
    for delay_ms in [250, 500] {
        assert_eq!(
            fee.accept_submit_reply(gateway(503, "screening_unavailable"), NOW),
            Ok(GaslessSubmitStep::Wait { delay_ms })
        );
        post(fee.resume().unwrap());
    }
    assert!(matches!(
        fee.accept_submit_reply(gateway(503, "screening_unavailable"), NOW),
        Err(GaslessFeeError::Refused {
            retryable: true,
            ..
        })
    ));
    assert!(!row_kept(&dir, &core));
}

#[test]
fn a_lock_before_an_execute_repeat_leaves_no_row() {
    let (dir, core) = wallet();
    let fee = executing(&core);
    assert_eq!(
        fee.accept_submit_reply(gateway(503, "screening_unavailable"), NOW),
        Ok(GaslessSubmitStep::Wait { delay_ms: 250 })
    );
    core.lock();
    assert_eq!(fee.resume(), Err(GaslessFeeError::Locked));
    core.unlock(PASSWORD.into()).unwrap();
    assert!(!row_kept(&dir, &core));
}

// The execute is out when the wallet locks: only its answer can say the relay never had it.
#[test]
fn a_lock_with_an_execute_out_keeps_the_row_until_a_certain_refusal() {
    for (answer, kept) in [
        (gateway(503, "screening_unavailable"), false),
        (gateway(502, "relay_unavailable"), true),
    ] {
        let (dir, core) = wallet();
        let fee = executing(&core);
        core.lock();
        core.unlock(PASSWORD.into()).unwrap();
        assert!(row_kept(&dir, &core), "unanswered");
        assert!(fee.accept_submit_reply(answer, NOW).is_err());
        assert_eq!(row_kept(&dir, &core), kept);
    }
}

// Anything the relay may have seen keeps the row, a pre-forward code in a 2xx body included, and
// also after a repeat; a stray second answer to a lost execute does not remove it.
#[test]
fn an_ambiguous_execute_answer_keeps_the_row() {
    for answer in [
        gateway(502, "address_not_allowed"),
        gateway(200, "address_not_allowed"),
        lost(),
    ] {
        for repeated in [false, true] {
            let (dir, core) = wallet();
            let fee = executing(&core);
            if repeated {
                fee.accept_submit_reply(gateway(503, "screening_unavailable"), NOW)
                    .unwrap();
                post(fee.resume().unwrap());
            }
            assert!(matches!(
                fee.accept_submit_reply(answer.clone(), NOW),
                Err(GaslessFeeError::Lost { .. })
            ));
            assert_eq!(
                fee.accept_submit_reply(gateway(403, "address_not_allowed"), NOW),
                Err(GaslessFeeError::NotFound)
            );
            assert!(row_kept(&dir, &core));
        }
    }
}

/// A gateway that repeats a nonce gives two submissions one message, so one row: the second is
/// never posted, or one's refusal would remove the row guarding the other's lost execute.
#[test]
fn a_message_already_journaled_is_never_posted_again() {
    let (_dir, core) = wallet();
    let [first, second] = [(); 2].map(|()| {
        let (fee, offer) = offered(&transfer(&core, ACCOUNT_1, "0"));
        post(fee.choose(offer, Some(prices()), NOW).unwrap());
        fee
    });
    let build = || built(&typed_data(AMOUNT, "0x3e8"));
    post(first.accept_submit_reply(build(), NOW).unwrap());
    assert!(matches!(
        second.accept_submit_reply(build(), NOW),
        Err(GaslessFeeError::Refused { .. })
    ));
    let rows = || core.activity(account_id(&core)).unwrap().len();
    assert_eq!(rows(), 1, "the first submission's row stays");
    assert!(first
        .accept_submit_reply(gateway(403, "address_not_allowed"), NOW)
        .is_err());
    assert_eq!(rows(), 0);
}

#[test]
fn an_earlier_offer_waits_for_the_accounts_live_relay() {
    let (_dir, core) = wallet();
    let plan = transfer(&core, ACCOUNT_1, "0");
    let (fee, offer) = offered(&plan);
    let first = executing(&core);
    assert!(matches!(
        fee.choose(offer.clone(), Some(prices()), NOW),
        Err(GaslessFeeError::Refused { .. })
    ));
    // A definite pre-forward refusal frees the account. The stale choice did not take its plan.
    assert!(first
        .accept_submit_reply(gateway(403, "address_not_allowed"), NOW)
        .is_err());
    post(fee.choose(offer, Some(prices()), NOW).unwrap());
}

fn awaiting_build(core: &Arc<WalletCore>) -> Arc<GaslessFee> {
    let (fee, offer) = offered(&transfer(core, ACCOUNT_1, "0"));
    post(fee.choose(offer, Some(prices()), NOW).unwrap());
    fee
}

fn other_nonce() -> HttpOutcome {
    let mut typed = typed_data(AMOUNT, "0x3e8");
    typed["message"]["Nonce"] = json!("0x6");
    built(&typed)
}

#[test]
fn a_different_nonce_cannot_bypass_a_pending_execute() {
    let (_dir, core) = wallet();
    let later = awaiting_build(&core);
    let first = executing(&core);
    assert!(matches!(
        later.accept_submit_reply(other_nonce(), NOW),
        Err(GaslessFeeError::Refused { .. })
    ));
    assert_eq!(core.relay_signatures(account_id(&core)).len(), 1);
    let rows = core.activity(account_id(&core)).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].relay.as_ref().unwrap().nonce, "0x5");
    // The competing refusal must not prevent settlement of the original request.
    assert!(matches!(
        first.accept_submit_reply(result(json!({"transaction_hash": "0x7a1ce5"})), NOW),
        Ok(GaslessSubmitStep::Submitted { .. })
    ));
    assert!(core.activity(account_id(&core)).unwrap()[0].relay.is_none());
}

#[test]
fn competing_build_replies_hand_out_one_execute() {
    let (_dir, core) = wallet();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let fees = [awaiting_build(&core), awaiting_build(&core)];
    let threads = fees
        .into_iter()
        .zip([built(&typed_data(AMOUNT, "0x3e8")), other_nonce()])
        .map(|(fee, build)| {
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                match fee.accept_submit_reply(build, NOW) {
                    Ok(step) => {
                        assert_eq!(method(&post(step)), "paymaster_executeTransaction");
                        true
                    }
                    Err(GaslessFeeError::Refused { .. }) => false,
                    other => panic!("unexpected build result: {other:?}"),
                }
            })
        })
        .collect::<Vec<_>>();
    let outcomes: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_ne!(outcomes[0], outcomes[1]);
    assert_eq!(core.relay_signatures(account_id(&core)).len(), 1);
    assert_eq!(core.activity(account_id(&core)).unwrap().len(), 1);
}
