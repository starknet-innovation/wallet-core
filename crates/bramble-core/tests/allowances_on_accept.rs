//! A batch's allowance changes reach the log only once its write may be on chain, as the
//! extension's `recordApproveAllowances` runs only for an accepted or indeterminate broadcast
//! (`allowance-ops.ts`'s `submitRevoke`, `provider-ops.ts`'s `recordSubmitted`): the node
//! accepted it (even under another hash), or its answer was lost. A node's refusal files nothing,
//! and nothing is filed twice.

use crate::plan_support;

use plan_support::node::*;
use plan_support::*;
use serde_json::json;
use starknet_wallet_core::send::calls::Call;
use starknet_wallet_core::send::plan::{Invoke, Kind, Plan};
use starknet_wallet_core::send::review_flags::ReviewContext;
use starknet_wallet_core::send::types::{SendFailureCode as Code, SendStep, StepReply};
use starknet_wallet_core::{felt, Felt};

/// A plan for one `approve(ACCOUNT_1, 1)` on STRK, run to its review.
fn approve_plan(host: &Host, node: &mut Node) -> Plan {
    let account = oz_account(host);
    let approve = Call {
        contract_address: f(STRK),
        entrypoint: "approve".into(),
        calldata: vec![f(ACCOUNT_1), Felt::ONE, Felt::ZERO],
    };
    let context = ReviewContext::default();
    let batch = Invoke::reviewed(
        &account,
        vec![approve],
        &bramble_core::SEND_POLICY,
        &context,
    );
    let mut plan = Plan::new(
        account,
        Kind::Invoke(Box::new(batch.unwrap())),
        bramble_core::SEND_POLICY,
    );
    let first = plan.advance(host, StepReply::Start).unwrap();
    assert_eq!(
        run_until(&mut plan, host, node, first, never),
        SendStep::Review
    );
    plan
}

/// Confirms `plan` and stops at its invoke's write, unanswered.
fn to_invoke_write(plan: &mut Plan, host: &Host, node: &mut Node) -> (u64, SendStep) {
    let step = plan.advance(host, StepReply::Confirm).unwrap();
    let write = run_until(plan, host, node, step, |method, _| {
        method == "starknet_addInvokeTransaction"
    });
    (parts(&write).0, write)
}

fn refused(plan: &mut Plan, host: &Host, id: u64) -> Code {
    let answer = json!({"error": {"code": 55, "message": "Account validation failed"}});
    match plan.advance(host, reply(id, &answer)).unwrap() {
        SendStep::Failed { failure } => failure.code,
        other => panic!("expected a failure, got {other:?}"),
    }
}

#[test]
fn an_accepted_write_files_its_changes_once_under_its_hash() {
    let host = Host::new();
    let mut node = Node::sepolia(true);
    let mut plan = approve_plan(&host, &mut node);
    let (id, write) = to_invoke_write(&mut plan, &host, &mut node);
    assert!(host.filed.borrow().is_empty(), "nothing before the answer");
    let (_, method, params, _) = parts(&write);
    let accepted = node.reply(&method, &params, Some(latest_hash(&host)));
    let SendStep::Broadcast { hash } = plan.advance(&host, reply(id, &accepted)).unwrap() else {
        panic!("not accepted");
    };
    let step = plan.advance(&host, StepReply::Proceed).unwrap();
    assert!(matches!(
        run_until(&mut plan, &host, &mut node, step, never),
        SendStep::Finished { .. }
    ));
    let filed = host.filed.borrow();
    let [(filed_hash, changes)] = &filed[..] else {
        panic!("filed {} times", filed.len());
    };
    assert_eq!(felt::canonical(filed_hash), hash);
    assert_eq!(changes[..], *plan.invoke().unwrap().allowance_changes());
}

#[test]
fn a_refused_write_files_nothing() {
    let host = Host::new();
    let mut node = Node::sepolia(true);
    let mut plan = approve_plan(&host, &mut node);
    let (id, _) = to_invoke_write(&mut plan, &host, &mut node);
    assert_eq!(refused(&mut plan, &host, id), Code::NodeError);
    assert!(host.filed.borrow().is_empty());
}

#[test]
fn a_lost_answer_files_its_changes_once() {
    // `IndeterminateRpcWriteError`: the extension files under the signed hash.
    let host = Host::new();
    let mut node = Node::sepolia(true);
    let mut plan = approve_plan(&host, &mut node);
    let (id, _) = to_invoke_write(&mut plan, &host, &mut node);
    let step = plan
        .advance(&host, StepReply::TransportFailure { id, now_ms: NOW })
        .unwrap();
    let SendStep::Failed { failure } = step else {
        panic!("expected a failure, got {step:?}");
    };
    assert_eq!(failure.code, Code::SubmissionIndeterminate);
    let filed = host.filed.borrow();
    assert_eq!(filed.len(), 1);
    assert_eq!(Some(felt::canonical(&filed[0].0)), failure.hash);
}

#[test]
fn a_reply_naming_another_hash_files_once_under_the_signed_hash() {
    // The node accepted something, so the signed write may be on chain: its changes are filed
    // under the hash the wallet signed, never the one the node named.
    let host = Host::new();
    let mut node = Node::sepolia(true);
    let mut plan = approve_plan(&host, &mut node);
    let (id, _) = to_invoke_write(&mut plan, &host, &mut node);
    let signed = latest_hash(&host);
    let other = json!({"result": {"transaction_hash": "0x123"}});
    let SendStep::Failed { failure } = plan.advance(&host, reply(id, &other)).unwrap() else {
        panic!("expected a failure");
    };
    assert_eq!(failure.code, Code::HashMismatch);
    let filed = host.filed.borrow();
    let [(filed_hash, changes)] = &filed[..] else {
        panic!("filed {} times", filed.len());
    };
    assert_eq!(felt::canonical(filed_hash), signed);
    assert_eq!(changes[..], *plan.invoke().unwrap().allowance_changes());
}

#[test]
fn an_accepted_deployment_then_a_refused_invoke_files_nothing() {
    let host = Host::new();
    let mut node = Node::sepolia(false);
    let mut plan = approve_plan(&host, &mut node);
    let (id, _) = to_invoke_write(&mut plan, &host, &mut node);
    assert!(node.deployed, "the deployment was accepted first");
    assert_eq!(
        refused(&mut plan, &host, id),
        Code::DeploymentThenInvokeUnconfirmed
    );
    assert!(host.filed.borrow().is_empty());
}

/// The first send filed them when it was accepted; again would apply a relative change twice.
#[test]
fn a_gateway_refused_resend_of_a_live_batch_files_nothing_more() {
    let host = Host::new();
    let mut node = Node::sepolia(true);
    let mut first = approve_plan(&host, &mut node);
    let (id, write) = to_invoke_write(&mut first, &host, &mut node);
    let (_, method, params, _) = parts(&write);
    let accepted = node.reply(&method, &params, Some(latest_hash(&host)));
    first.advance(&host, reply(id, &accepted)).unwrap();
    let mut resend = approve_plan(&host, &mut node);
    let (id, _) = to_invoke_write(&mut resend, &host, &mut node);
    let refusal = StepReply::Rpc {
        id,
        body: r#"{"error":"screening_pending"}"#.into(),
        now_ms: NOW,
        status: Some(503),
        url: Some("https://wallet.nodes.starknet.org/rpc/sepolia/v0_10".into()),
    };
    let SendStep::Failed { failure } = resend.advance(&host, refusal).unwrap() else {
        panic!("expected a failure");
    };
    assert_eq!(failure.code, Code::SubmissionIndeterminate);
    assert_eq!(host.filed.borrow().len(), 1);
}

#[cfg(feature = "testing")]
mod wallet {
    //! The same rule through mobile's `TransferPlan`, against the allowance file itself.

    use crate::send_support::*;
    use bramble_core::{SendFailureCode, SendStep, StepReply, TokenPreferences};
    use serde_json::{json, Value};

    const STRK_ID: &str = "0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
    const SPENDER: &str = "0x41fd22b238fa21cfcf5dd45a8548974d8263b3a531a60388411c5e230f97023";
    const FILE: &str = "allowances.v1.json";

    #[test]
    fn a_refused_revoke_leaves_the_allowance_file_unchanged() {
        let (dir, core) = wallet();
        let account = format!("SN_SEPOLIA:{ACCOUNT_0}");
        let id = format!("{account}:{STRK_ID}:{SPENDER}");
        let seeded = json!([{"accountId": account, "amount": "1000", "id": id,
            "networkId": "SN_SEPOLIA", "spender": SPENDER, "token": STRK_ID}]);
        std::fs::write(dir.path().join(FILE), seeded.to_string()).unwrap();
        let before = std::fs::read(dir.path().join(FILE)).unwrap();

        let revoke = core
            .clone()
            .prepare_revoke(account, id, TokenPreferences::new(None))
            .unwrap();
        let plan = revoke.plan(Some("100000000000000000000".into())).unwrap();
        let mut node = sepolia(true);
        let first = plan.advance(StepReply::Start).unwrap();
        assert_eq!(
            run_until(&plan, &core, &mut node, first, never),
            SendStep::Review
        );
        let step = plan.advance(StepReply::Confirm).unwrap();
        let write = run_until(&plan, &core, &mut node, step, |_, is_write| is_write);
        let (write_id, method, _, _) = rpc_parts(&write);
        assert_eq!(method, "starknet_addInvokeTransaction");
        let answer: Value = json!({"error": {"code": 55, "message": "Account validation failed"}});
        let failure = failure(plan.advance(rpc_reply(write_id, &answer)).unwrap());
        assert_eq!(failure.code, SendFailureCode::NodeError);
        assert_eq!(std::fs::read(dir.path().join(FILE)).unwrap(), before);
    }
}
