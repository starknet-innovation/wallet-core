//! The receipt fee a settled send records (P2), against a canned node through `WalletCore`.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::send_support;

use bramble_core::{SendStep, StepReply, TxStatus};
use send_support::*;
use serde_json::json;

/// The receipt's fee is read once, after the status that settled the send (`tx-reconcile.ts`),
/// and only for this wallet's own record; a refresh of a row that has its fee reads no receipt.
#[test]
fn a_settled_send_records_its_receipt_fee_once() {
    let (_dir, core) = wallet();
    let mut node = sepolia(true);
    let plan = reviewed(&core, &mut node, ACCOUNT_1);
    let step = plan.advance(StepReply::Confirm).unwrap();
    let broadcast = run_until(&plan, &core, &mut node, step, never);
    assert!(matches!(broadcast, SendStep::Broadcast { .. }));
    let mut receipts = 0;
    let first = plan.advance(StepReply::Proceed).unwrap();
    let done = run_until(&plan, &core, &mut node, first, |method, _| {
        receipts += usize::from(method == "starknet_getTransactionReceipt");
        false
    });
    assert!(matches!(
        done,
        SendStep::Finished {
            status: TxStatus::Accepted,
            ..
        }
    ));
    assert_eq!(receipts, 1);
    let account = oz_id(&core, bramble_core::NetworkId::Sepolia, 0);
    let record = core.activity(account.clone()).unwrap().remove(0);
    assert_eq!(record.origin, Some(bramble_core::ActivityOrigin::Wallet));
    let fee = record.fee_paid.clone().unwrap();
    assert_eq!(
        (fee.amount.as_str(), fee.unit),
        ("0x2386f26fc10000", bramble_core::FeeUnit::Fri)
    );
    assert_eq!(
        bramble_core::activity_fee_text(record.clone()).as_deref(),
        Some("0.01 STRK")
    );
    // Sepolia has no fiat, so no price was captured, and none is shown.
    assert_eq!(record.submitted_price, None);

    let refresh = core.clone().refresh_activity(account, record.hash).unwrap();
    let (id, method, ..) = rpc_parts(&refresh.advance(StepReply::Start).unwrap());
    assert_eq!(method, "starknet_getTransactionStatus");
    let accepted =
        json!({"result": {"finality_status": "ACCEPTED_ON_L2", "execution_status": "SUCCEEDED"}});
    let step = refresh.advance(rpc_reply(id, &accepted)).unwrap();
    assert!(matches!(
        step,
        SendStep::Finished {
            status: TxStatus::Accepted,
            ..
        }
    ));
}

/// An undeployed account's send reads the deployment's receipt before the invoke; that receipt
/// records the deploy row's fee, with no extra read.
#[test]
fn a_deployment_records_its_receipt_fee() {
    let (_dir, core) = wallet();
    let mut node = sepolia(false);
    let plan = reviewed(&core, &mut node, ACCOUNT_1);
    assert!(plan.current_review().unwrap().requires_deployment);
    let step = plan.advance(StepReply::Confirm).unwrap();
    let broadcast = run_until(&plan, &core, &mut node, step, never);
    assert!(matches!(broadcast, SendStep::Broadcast { .. }));
    let account = oz_id(&core, bramble_core::NetworkId::Sepolia, 0);
    let deploy = core
        .activity(account)
        .unwrap()
        .into_iter()
        .find(|record| record.summary == "Deploy account contract")
        .unwrap();
    assert_eq!(
        bramble_core::activity_fee_text(deploy).as_deref(),
        Some("0.01 STRK")
    );
}

/// A reverted send whose receipt read failed is never observed again: the slow pass's backfill
/// (A13, `feeBackfill`) names it, its refresh reads the fee, and then it is no longer named.
#[test]
fn the_slow_pass_backfills_a_fee_the_settling_read_missed() {
    let (_dir, core) = wallet();
    let mut node = sepolia(true);
    node.status = json!({"finality_status": "ACCEPTED_ON_L2", "execution_status": "REVERTED"});
    let plan = reviewed(&core, &mut node, ACCOUNT_1);
    let step = plan.advance(StepReply::Confirm).unwrap();
    let broadcast = run_until(&plan, &core, &mut node, step, never);
    assert!(matches!(broadcast, SendStep::Broadcast { .. }));
    let first = plan.advance(StepReply::Proceed).unwrap();
    let receipt = run_until(&plan, &core, &mut node, first, |method, _| {
        method == "starknet_getTransactionReceipt"
    });
    let lost = json!({"error": {"code": -32603, "message": "Internal error"}});
    let done = plan
        .advance(rpc_reply(rpc_parts(&receipt).0, &lost))
        .unwrap();
    assert!(matches!(
        done,
        SendStep::Finished {
            status: TxStatus::Reverted,
            ..
        }
    ));
    let account = oz_id(&core, bramble_core::NetworkId::Sepolia, 0);
    let record = core.activity(account.clone()).unwrap().remove(0);
    assert_eq!(record.fee_paid, None);
    assert!(!bramble_core::activity_needs_observation(
        record.clone(),
        NOW
    ));

    let due = core.activity_fee_backfill(account.clone(), NOW).unwrap();
    assert_eq!(due, vec![record.hash.clone()]);
    let refresh = core
        .clone()
        .refresh_activity(account.clone(), due[0].clone())
        .unwrap();
    let first = refresh.advance(StepReply::Start).unwrap();
    let done = run_until(&refresh, &core, &mut node, first, never);
    assert!(matches!(
        done,
        SendStep::Finished {
            status: TxStatus::Reverted,
            ..
        }
    ));
    let record = core.activity(account.clone()).unwrap().remove(0);
    assert!(record.fee_paid.is_some());
    assert!(core.activity_fee_backfill(account, NOW).unwrap().is_empty());
}
