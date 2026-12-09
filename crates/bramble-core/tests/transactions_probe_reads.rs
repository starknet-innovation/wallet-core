//! The send plan's account-state reads past the extension's: a deployed account's nonce read
//! never falls back to 0, and an OpenZeppelin account's class must be the one it deploys (audit
//! L5, L6).

use crate::plan_support;

use plan_support::node::*;
use plan_support::*;
use serde_json::json;
use starknet_wallet_core::send::types::{SendFailureCode as Code, SendStep, StepReply};

/// Starts a review and answers the chain read; returns the class read's id.
fn class_read(host: &Host, plan: &mut starknet_wallet_core::send::plan::Plan) -> u64 {
    let (id, ..) = parts(&plan.advance(host, StepReply::Start).unwrap());
    let chain = json!({"result": "0x534e5f5345504f4c4941"});
    let (id, method, ..) = parts(&plan.advance(host, reply(id, &chain)).unwrap());
    assert_eq!(method, "starknet_getClassHashAt");
    id
}

#[test]
fn a_nonce_error_on_a_deployed_account_is_never_signed_as_zero() {
    let host = Host::new();
    let mut node = Node::sepolia(true);
    let mut plan = reviewed(&host, &mut node, ACCOUNT_1);
    let step = plan.advance(&host, StepReply::Confirm).unwrap();
    let step = run_until(&mut plan, &host, &mut node, step, |m, _| {
        m == "starknet_getNonce"
    });
    let (id, ..) = parts(&step);
    let internal = json!({"error": {"code": 1, "message": "internal error"}});
    let failure = failure(plan.advance(&host, reply(id, &internal)).unwrap());
    assert_eq!(failure.code, Code::PreparationUnavailable);
    assert_eq!(plan.signatures_made(), 0);
}

#[test]
fn a_nonce_error_at_review_of_a_deployed_account_leaves_no_fee() {
    let host = Host::new();
    let mut plan = transfer_plan(&host, ACCOUNT_1);
    let id = class_read(&host, &mut plan);
    let step = plan.advance(&host, reply(id, &json!({"result": OZ_CLASS})));
    let (id, method, ..) = parts(&step.unwrap());
    assert_eq!(method, "starknet_getNonce");
    let internal = json!({"error": {"code": 1, "message": "internal error"}});
    assert_eq!(
        plan.advance(&host, reply(id, &internal)).unwrap(),
        SendStep::Review
    );
    assert!(!plan.current_review().unwrap().can_confirm);
}

#[test]
fn an_openzeppelin_account_running_another_class_is_refused() {
    let host = Host::new();
    let mut plan = transfer_plan(&host, ACCOUNT_1);
    let id = class_read(&host, &mut plan);
    let step = plan
        .advance(&host, reply(id, &json!({"result": "0x1"})))
        .unwrap();
    assert_eq!(failure(step).code, Code::AccountClassUnrecognised);
}

#[test]
fn an_openzeppelin_class_that_is_not_a_felt_is_unreadable() {
    let host = Host::new();
    let mut plan = transfer_plan(&host, ACCOUNT_1);
    let id = class_read(&host, &mut plan);
    let step = plan
        .advance(&host, reply(id, &json!({"result": {}})))
        .unwrap();
    assert_eq!(step, SendStep::Review);
    assert!(!plan.current_review().unwrap().can_confirm);
}
