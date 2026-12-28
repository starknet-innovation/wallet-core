//! Preparing and running a send through mobile's wallet against a canned node: the record a plan
//! signs for, the address book and tracked tokens behind its flags, the refusals made before a
//! plan exists, and the activity store the plan's host writes. The plan mechanism itself
//! (ordering, fee ceilings, the deployment wait, node errors) is wallet-core's
//! `transactions_plan_mechanism.rs`. Nothing touches a network; lock and close semantics are in
//! `transactions_lifecycle.rs`.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::send_support;

use bramble_core::{
    ReviewFlag, SendError, SendFailure, SendFailureCode, SendStep, StepReply, TransferPlan,
    TxStatus, WalletCore,
};
use send_support::*;

#[test]
fn deployed_send_confirms_and_records() {
    let (_dir, core) = wallet();
    let mut node = sepolia(true);
    let plan = reviewed(&core, &mut node, ACCOUNT_1);
    let review = plan.current_review().unwrap();
    assert!(review.can_confirm && !review.requires_deployment);
    assert_eq!(review.fee.unwrap().display, "0.008053 STRK");
    assert_eq!(review.recipient_short, "0x03fa…41a3");
    let step = plan.advance(StepReply::Confirm).unwrap();
    let SendStep::Broadcast { hash } = run_until(&plan, &core, &mut node, step, never) else {
        panic!("no broadcast");
    };
    let finished = run_until(
        &plan,
        &core,
        &mut node,
        plan.advance(StepReply::Proceed).unwrap(),
        never,
    );
    assert_eq!(
        finished,
        SendStep::Finished {
            status: TxStatus::Accepted,
            explorer_url: Some(format!("https://sepolia.starkscan.co/tx/{hash}")),
            hash: hash.clone(),
        }
    );
    let record = &core
        .activity(oz_id(&core, bramble_core::NetworkId::Sepolia, 0))
        .unwrap()[0];
    assert_eq!(
        (record.hash.as_str(), record.status),
        (hash.as_str(), TxStatus::Accepted)
    );
}

#[test]
fn zero_recipient_is_refused_before_any_estimate() {
    let (_dir, core) = wallet();
    for zero in [
        "0x0",
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        " 0X0 ",
    ] {
        let result = core.clone().prepare_transfer(request(zero));
        assert_eq!(result.err(), Some(SendError::InvalidRecipient), "{zero}");
    }
    let mut unknown = request(ACCOUNT_1);
    unknown.token_address = "0x123".into();
    assert_eq!(
        core.clone().prepare_transfer(unknown).err(),
        Some(SendError::UnknownToken)
    );
}

#[test]
fn a_twin_of_a_saved_contact_is_refused() {
    let (_dir, core) = wallet();
    let mut node = sepolia(true);
    let contact = "0x0555aa7890abcdef1234567890abcdef1234567890abcdef1234567890aabbcc";
    core.save_contact(
        bramble_core::NetworkId::Sepolia,
        "Rent".into(),
        contact.into(),
        None,
        None,
    )
    .unwrap();
    let twin = "0x555af000000000000000000000000000000000000000000000000000000bbcc";
    let plan = reviewed(&core, &mut node, twin);
    let review = plan.current_review().unwrap();
    assert!(review.flags.contains(&ReviewFlag::AddressPoisoning) && !review.can_confirm);
    assert_eq!(
        failure(plan.advance(StepReply::Confirm).unwrap()).code,
        SendFailureCode::PoisonedRecipient
    );
}

/// `walletPaidRecipients` (audit #163): an unsaved address this wallet itself paid is trusted, so
/// its twin is refused; a row merged from chain history (no `origin`) trusts nothing.
#[test]
fn a_twin_of_a_wallet_paid_recipient_is_refused_but_not_of_a_chain_row() {
    let (dir, core) = wallet();
    let paid = "0x0555aa7890abcdef1234567890abcdef1234567890abcdef1234567890aabbcc";
    let seen = "0x0666aa7890abcdef1234567890abcdef1234567890abcdef1234567890ddeeff";
    let row = |hash: &str, counterparty: &str| {
        serde_json::json!({
            "accountId": "SN_SEPOLIA:0x1", "counterparty": counterparty, "hash": hash,
            "kind": "transfer", "networkId": "SN_SEPOLIA", "status": "accepted",
            "submittedAt": 1, "summary": "Sent 1 STRK",
        })
    };
    let mut wallet_row = row("0xa1", paid);
    wallet_row["origin"] = "wallet".into();
    let file = serde_json::json!({
        "version": 1,
        "scopes": { "SN_SEPOLIA:0x1": [wallet_row, row("0xa2", seen)] },
    });
    std::fs::write(dir.path().join("activity.v1.json"), file.to_string()).unwrap();
    let mut node = sepolia(true);
    let paid_twin = format!("0x555af{}bbcc", "0".repeat(54));
    let review = reviewed(&core, &mut node, &paid_twin)
        .current_review()
        .unwrap();
    assert!(review.flags.contains(&ReviewFlag::AddressPoisoning) && !review.can_confirm);
    let seen_twin = format!("0x666af{}eeff", "0".repeat(54));
    let review = reviewed(&core, &mut node, &seen_twin)
        .current_review()
        .unwrap();
    assert!(review.flags.is_empty() && review.can_confirm, "{review:?}");
}

#[test]
fn self_transfer_is_flagged_but_allowed() {
    let (_dir, core) = wallet();
    let mut node = sepolia(true);
    let review = reviewed(&core, &mut node, ACCOUNT_0)
        .current_review()
        .unwrap();
    assert_eq!(review.flags, vec![ReviewFlag::SelfTransfer]);
    assert!(review.can_confirm);
}

#[test]
fn a_tracked_token_recipient_is_warned_but_allowed() {
    let (_dir, core) = wallet();
    let mut node = sepolia(true);
    // Not a bundled or curated token: only the tracked list makes it known.
    let token = "0x7e57ab1ec0de";
    let mut request = request(token);
    // A host entry that is not a felt is ignored rather than failing the send.
    request.tracked_tokens = vec!["not a token".into(), token.into()];
    let plan = core.clone().prepare_transfer(request).unwrap();
    let first = plan.advance(StepReply::Start).unwrap();
    assert_eq!(
        run_until(&plan, &core, &mut node, first, never),
        SendStep::Review
    );
    let review = plan.current_review().unwrap();
    assert_eq!(review.flags, vec![ReviewFlag::TokenContractRecipient]);
    assert!(review.can_confirm);
}

#[test]
fn a_locked_wallet_cannot_prepare() {
    let (_dir, core) = wallet();
    let first = oz_id(&core, bramble_core::NetworkId::Sepolia, 0);
    core.lock();
    assert_eq!(
        core.clone().prepare_transfer(request(ACCOUNT_1)).err(),
        Some(SendError::Locked)
    );
    assert_eq!(
        core.clone().prepare_deployment(first.clone()).err(),
        Some(SendError::Locked)
    );
    core.unlock(PASSWORD.into()).unwrap();
    let mut beyond = request(ACCOUNT_1);
    beyond.account_id = "SN_SEPOLIA:0x5".into();
    assert_eq!(
        core.clone().prepare_transfer(beyond).err(),
        Some(SendError::UnknownAccount)
    );
    let mut elsewhere = request(ACCOUNT_1);
    elsewhere.account_id = oz_id(&core, bramble_core::NetworkId::Mainnet, 0);
    assert_eq!(
        core.clone().prepare_transfer(elsewhere).err(),
        Some(SendError::UnknownAccount),
        "the record must be on the request's network"
    );
}

/// Signing goes through the account record. Every family at one index shares a key, so a Braavos
/// record plans like an OpenZeppelin or Ready record; the plan reads the chain before it signs.
/// A vault still waiting for discovery has nothing to send from.
#[test]
fn braavos_records_plan_like_other_families() {
    let (_dir, _clock, core) = common_pending();
    let class = |label: &str| {
        bramble_core::account_classes()
            .into_iter()
            .find(|class| class.label == label)
            .unwrap()
            .class_hash
    };
    assert_eq!(
        core.clone().prepare_transfer(request(ACCOUNT_1)).err(),
        Some(SendError::UnknownAccount),
        "recovery pending"
    );
    let restored = core
        .restore_recovered_accounts(
            bramble_core::NetworkId::Sepolia,
            vec![
                bramble_core::RecoverySelection {
                    family: bramble_core::AccountFamily::OpenZeppelin,
                    account_index: 0,
                    ladder: None,
                    class_hash: None,
                    address: None,
                },
                bramble_core::RecoverySelection {
                    family: bramble_core::AccountFamily::Argent,
                    account_index: 0,
                    ladder: None,
                    class_hash: Some(class("argent 0.4.0")),
                    address: None,
                },
                bramble_core::RecoverySelection {
                    family: bramble_core::AccountFamily::Braavos,
                    account_index: 0,
                    ladder: None,
                    class_hash: Some(class("braavos 1.0.0")),
                    address: None,
                },
            ],
        )
        .unwrap();
    // Ready (Argent) and Braavos records plan like OpenZeppelin ones; their chain state is
    // judged by the plan (wallet-core's `transactions_plan_parity.rs` and
    // `transactions_refusal_parity.rs`).
    let braavos = &restored[2];
    let mut transfer = request(ACCOUNT_1);
    transfer.account_id = braavos.id.clone();
    assert!(core.clone().prepare_transfer(transfer).is_ok());
    assert!(core.clone().prepare_deployment(braavos.id.clone()).is_ok());
    let mut ready = request(ACCOUNT_1);
    ready.account_id = restored[1].id.clone();
    assert!(core.clone().prepare_transfer(ready).is_ok());
    assert!(core
        .clone()
        .prepare_deployment(restored[1].id.clone())
        .is_ok());
    for record in &restored[1..] {
        // Reading activity is not signing; any stored record may be read.
        assert!(core.activity(record.id.clone()).unwrap().is_empty());
    }
    assert!(core.clone().prepare_transfer(request(ACCOUNT_1)).is_ok());
}

/// The gateway's refusal of `plan`'s write, reached from its review.
fn gateway_refused(core: &WalletCore, plan: &TransferPlan) -> SendFailure {
    let step = plan.advance(StepReply::Confirm).unwrap();
    let write = run_until(plan, core, &mut sepolia(true), step, |_, write| write);
    let refusal = StepReply::Rpc {
        id: rpc_parts(&write).0,
        body: r#"{"error":"screening_pending"}"#.into(),
        now_ms: NOW,
        status: Some(503),
        url: Some("https://wallet.nodes.starknet.org/rpc/sepolia/v0_10".into()),
    };
    failure(plan.advance(refusal).unwrap())
}

#[test]
fn a_gateway_refusal_drops_only_the_row_its_own_send_wrote() {
    let (_dir, core) = wallet();
    let mut node = sepolia(true);
    let rows = || {
        core.activity(oz_id(&core, bramble_core::NetworkId::Sepolia, 0))
            .unwrap()
    };
    let plan = reviewed(&core, &mut node, ACCOUNT_1);
    let failed = gateway_refused(&core, &plan);
    assert_eq!(failed.code, SendFailureCode::GatewayRefused);
    assert!(rows().is_empty());

    // The same send twice before the first is in a block signs one hash.
    let first = reviewed(&core, &mut node, ACCOUNT_1);
    let step = first.advance(StepReply::Confirm).unwrap();
    let SendStep::Broadcast { hash } = run_until(&first, &core, &mut node, step, never) else {
        panic!("no broadcast");
    };
    let resend = reviewed(&core, &mut node, ACCOUNT_1);
    let failed = gateway_refused(&core, &resend);
    assert_eq!(
        (failed.code, failed.hash),
        (SendFailureCode::SubmissionIndeterminate, Some(hash.clone()))
    );
    assert_eq!(rows().len(), 1);
    assert_eq!(
        (&rows()[0].hash, rows()[0].status),
        (&hash, TxStatus::Pending)
    );
}

/// A row that could not be saved is not an earlier send's: the refusal still sent nothing.
#[test]
fn a_gateway_refusal_after_a_failed_save_is_still_a_refusal() {
    let (dir, core) = wallet();
    let plan = reviewed(&core, &mut sepolia(true), ACCOUNT_1);
    // The write-then-rename temporary cannot be written over a directory.
    let blocked = dir.path().join("activity.v1.json.tmp");
    std::fs::create_dir(&blocked).unwrap();
    let failed = gateway_refused(&core, &plan);
    assert_eq!(failed.code, SendFailureCode::GatewayRefused);
    assert_eq!(failed.hash, None);
    assert!(!dir.path().join("activity.v1.json").exists());
    assert!(blocked.is_dir(), "the save did fail");
}
