//! A write answered with DUPLICATE_TX (59): the node already holds a transaction with the signed
//! hash, so the plan reports an unknown outcome under that hash, never a refusal.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::send_support;

use bramble_core::{SendError, SendFailureCode, SendStep, StepReply, TxStatus};
use send_support::*;
use serde_json::json;

/// Sends to an account that is `deployed` or not, answers the first write with 59, and returns
/// the failure's code after checking its hash and the one pending row.
fn duplicate_write(deployed: bool, expected_method: &str) -> SendFailureCode {
    let (_dir, core) = wallet();
    let mut node = sepolia(deployed);
    let plan = reviewed(&core, &mut node, ACCOUNT_1);
    let step = plan.advance(StepReply::Confirm).unwrap();
    let write = run_until(&plan, &core, &mut node, step, |_, write| write);
    let (id, method, ..) = rpc_parts(&write);
    assert_eq!(method, expected_method);
    let hash = latest_hash(&core);
    let duplicate = json!({"error": {"code": 59,
        "message": "A transaction with the same hash already exists in the mempool"}});
    let failed = failure(plan.advance(rpc_reply(id, &duplicate)).unwrap());
    assert_eq!(failed.hash.as_deref(), Some(hash.as_str()));
    assert_eq!(failed.detail, None);
    // The plan is over: nothing can send the write again.
    assert_eq!(
        plan.advance(StepReply::WaitElapsed),
        Err(SendError::PlanClosed)
    );
    let account = oz_id(&core, bramble_core::NetworkId::Sepolia, 0);
    let records = core.activity(account.clone()).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(
        (records[0].hash.as_str(), records[0].status),
        (hash.as_str(), TxStatus::Pending)
    );
    // Only a status read settles it.
    let refresh = core.clone().refresh_activity(account, hash).unwrap();
    let first = refresh.advance(StepReply::Start).unwrap();
    assert!(matches!(
        run_until(&refresh, &core, &mut node, first, never),
        SendStep::Finished {
            status: TxStatus::Accepted,
            ..
        }
    ));
    failed.code
}

#[test]
fn a_duplicate_invoke_is_an_unknown_outcome_that_names_its_hash() {
    assert_eq!(
        duplicate_write(true, "starknet_addInvokeTransaction"),
        SendFailureCode::SubmissionIndeterminate
    );
}

#[test]
fn a_duplicate_automatic_deployment_is_an_unknown_outcome_that_names_its_hash() {
    assert_eq!(
        duplicate_write(false, "starknet_addDeployAccountTransaction"),
        SendFailureCode::DeploymentStatusUnknown
    );
}
