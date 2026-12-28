//! A write the wallet gateway refused before forwarding it (audit A3): nothing was submitted, so
//! the plan fails with `GatewayRefused` and drops the write's pending record. The same answer
//! from any other endpoint stays outcome-unknown, and HTTP 429 is the node's refusal. A resend
//! that signed an earlier send's hash is outcome-unknown too: the first copy may be on chain.

use crate::plan_support;
use crate::strk20_maturity_plan as proof;

use plan_support::node::*;
use plan_support::*;
use starknet_wallet_core::felt;
use starknet_wallet_core::send::plan::{Kind, PendingKind, PendingRecord, Plan, PlanHost};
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

/// Runs a plan to its accepted write, then an identical one whose write the gateway refuses.
fn refused_resend(make: impl Fn(&Host) -> Plan, deployed: bool, method: &str) -> SendFailure {
    let host = Host::new();
    let mut first = make(&host);
    let write = first_write(&mut first, &host, deployed, method);
    let (id, _, params, _) = parts(&write);
    let hash = latest_hash(&host);
    let accepted = Node::sepolia(deployed).reply(method, &params, Some(hash.clone()));
    first.advance(&host, reply(id, &accepted)).unwrap();
    let mut resend = make(&host);
    let write = first_write(&mut resend, &host, deployed, method);
    let failed = failure(answer(&mut resend, &host, &write, 503, GATEWAY));
    assert_eq!(host.records.borrow().len(), 1, "the first send's row stays");
    assert_eq!(latest_hash(&host), hash);
    assert_eq!(failed.hash, Some(hash));
    assert_eq!(resend.interrupted_failure().unwrap().hash, failed.hash);
    failed
}

#[test]
fn a_refused_resend_of_a_live_invoke_keeps_its_row() {
    let failed = refused_resend(
        |host| transfer_plan(host, ACCOUNT_1),
        true,
        "starknet_addInvokeTransaction",
    );
    assert_eq!(failed.code, Code::SubmissionIndeterminate);
}

#[test]
fn a_refused_resend_of_a_live_deployment_keeps_its_row() {
    let method = "starknet_addDeployAccountTransaction";
    let failed = refused_resend(|host| transfer_plan(host, ACCOUNT_1), false, method);
    assert_eq!(failed.code, Code::DeploymentStatusUnknown);
    let standalone = |host: &Host| {
        Plan::new(
            oz_account(host),
            Kind::Deployment,
            bramble_core::SEND_POLICY,
        )
    };
    let failed = refused_resend(standalone, false, method);
    assert_eq!(failed.code, Code::SubmissionIndeterminate);
}

/// A proof's journal is what resolves the first copy, so it is not rolled back.
#[test]
fn a_refused_resend_of_a_proof_keeps_its_journal() {
    let (host, line) = (Host::new(), proof::line());
    let (scope, hash) = (proof::scope(&host, &line), proof::signed_hash(&line));
    host.record_pending(PendingRecord {
        hash,
        kind: PendingKind::Deployment,
        summary: "the first copy".into(),
        submitted_at: NOW,
    });
    let mut plan = proof::reviewed(&host, &host, &line);
    let step = plan.advance(&host, StepReply::Confirm).unwrap();
    let id = proof::to_write(&mut plan, &host, &line, step);
    let refusal = StepReply::Rpc {
        id,
        body: r#"{"error":"screening_pending"}"#.into(),
        now_ms: NOW,
        status: Some(503),
        url: Some(GATEWAY.into()),
    };
    let failed = failure(plan.advance(&host, refusal).unwrap());
    assert_eq!(
        (failed.code, failed.hash),
        (Code::SubmissionIndeterminate, Some(felt::canonical(&hash)))
    );
    let journal = proof::store(&host).read(&scope).unwrap().unwrap();
    assert!(journal.names_hash(&hash), "{journal:?}");
    assert!(!host.live.is_live(&scope));
}
