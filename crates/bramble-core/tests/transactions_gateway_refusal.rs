//! A write the wallet gateway refused before forwarding it (audit A3): nothing was submitted, so
//! the plan fails with `GatewayRefused` and drops the write's pending record. The same answer
//! from any other endpoint stays outcome-unknown, and HTTP 429 is the node's refusal.

use crate::plan_support;

use plan_support::node::*;
use plan_support::*;
use starknet_wallet_core::felt;
use starknet_wallet_core::send::plan::{Kind, Plan};
use starknet_wallet_core::send::types::{
    SendError, SendFailure, SendFailureCode as Code, SendStep, StepReply,
};

const GATEWAY: &str = "https://wallet.nodes.starknet.org/rpc/sepolia/v0_10";

/// Answers the step `write` with the gateway-shaped `body` at `status` from `url`.
fn answer(plan: &mut Plan, host: &Host, write: &SendStep, status: u16, url: &str) -> SendStep {
    let reply = StepReply::Rpc {
        id: parts(write).0,
        body: r#"{"error":"screening_pending"}"#.into(),
        now_ms: NOW,
        status: Some(status),
        url: Some(url.into()),
    };
    plan.advance(host, reply).unwrap()
}

/// Reviews and confirms `plan` against a node where the account is `deployed`, and returns its
/// first write, unanswered.
fn first_write(plan: &mut Plan, host: &Host, deployed: bool, method: &str) -> SendStep {
    let mut node = Node::sepolia(deployed);
    let first = plan.advance(host, StepReply::Start).unwrap();
    assert_eq!(
        run_until(plan, host, &mut node, first, never),
        SendStep::Review
    );
    let step = plan.advance(host, StepReply::Confirm).unwrap();
    let write = run_until(plan, host, &mut node, step, |_, w| w);
    assert_eq!(parts(&write).1, method);
    write
}

fn refused(code: &str, hash: Option<String>) -> SendFailure {
    SendFailure {
        code: Code::GatewayRefused,
        hash,
        detail: Some(code.into()),
    }
}

#[test]
fn a_refused_invoke_drops_its_record_and_closes() {
    let host = Host::new();
    let mut plan = transfer_plan(&host, ACCOUNT_1);
    let write = first_write(&mut plan, &host, true, "starknet_addInvokeTransaction");
    assert_eq!(host.records.borrow().len(), 1);
    let failed = failure(answer(&mut plan, &host, &write, 503, GATEWAY));
    assert_eq!(failed, refused("screening_pending", None));
    assert!(host.records.borrow().is_empty(), "no pending row is kept");
    assert_eq!(
        plan.advance(&host, StepReply::Confirm),
        Err(SendError::PlanClosed)
    );
}

#[test]
fn a_refused_deployment_drops_its_record() {
    let host = Host::new();
    for mut plan in [
        transfer_plan(&host, ACCOUNT_1),
        Plan::new(
            oz_account(&host),
            Kind::Deployment,
            bramble_core::SEND_POLICY,
        ),
    ] {
        let write = first_write(
            &mut plan,
            &host,
            false,
            "starknet_addDeployAccountTransaction",
        );
        let failed = failure(answer(&mut plan, &host, &write, 503, GATEWAY));
        assert_eq!(failed, refused("screening_pending", None));
        assert!(host.records.borrow().is_empty());
    }
}

#[test]
fn a_refused_invoke_after_an_accepted_deployment_keeps_the_deployment() {
    let host = Host::new();
    let mut node = Node::sepolia(false);
    let mut plan = reviewed(&host, &mut node, ACCOUNT_1);
    let step = plan.advance(&host, StepReply::Confirm).unwrap();
    let invoke = run_until(&mut plan, &host, &mut node, step, |m, _| {
        m == "starknet_addInvokeTransaction"
    });
    let deployment = felt::canonical(&host.signed.borrow()[0]);
    let failed = failure(answer(&mut plan, &host, &invoke, 503, GATEWAY));
    assert_eq!(
        failed,
        refused("screening_pending", Some(deployment.clone()))
    );
    assert_eq!(
        latest_hash(&host),
        deployment,
        "only the deployment's row is left"
    );
    assert_eq!(host.records.borrow().len(), 1);
}

#[test]
fn the_same_answer_elsewhere_stays_unknown_and_429_is_a_refusal() {
    for (status, url, code) in [
        (
            503,
            "https://rpc.example/key",
            Code::SubmissionIndeterminate,
        ),
        (403, GATEWAY, Code::SubmissionIndeterminate),
        (429, "https://rpc.example/key", Code::NodeError),
    ] {
        let host = Host::new();
        let mut plan = transfer_plan(&host, ACCOUNT_1);
        let write = first_write(&mut plan, &host, true, "starknet_addInvokeTransaction");
        let failed = failure(answer(&mut plan, &host, &write, status, url));
        let hash = latest_hash(&host);
        assert_eq!(
            (failed.code, failed.hash),
            (code, Some(hash)),
            "{status} {url}"
        );
    }
}
