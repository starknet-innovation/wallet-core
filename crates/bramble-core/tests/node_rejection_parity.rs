//! The node's own reason for refusing a transaction (audit A12) against what the extension's own
//! code produced (`fixtures/extension-node-rejection.jsonl`, `bun run mobile:parity`). Each line
//! is one JSON-RPC `error`: `nodeRejectionReason` over the error starknet.js throws for it,
//! `networkRejectionMessage`, and the reply a dapp's invoke gets. Then the plan carries the reason
//! to the review (`fee_rejection`) and to a `NodeError` failure's `detail`.

use crate::plan_support;

use plan_support::node::*;
use plan_support::*;
use serde_json::{json, Value};
use starknet_wallet_core::dapp::WalletRpcError;
use starknet_wallet_core::send::judge::{answer, write, Answer, WriteAnswer};
use starknet_wallet_core::send::node_rejection::network_rejection_message;
use starknet_wallet_core::send::types::{SendFailureCode as Code, SendStep, StepReply};
use starknet_wallet_core::Felt;

// The extension reads the sentence with `errorForMessage`, so a node reason naming one of its
// patterns picks that code. The core answers a failed invoke itself, and node text never
// chooses a dapp's error code: these two stay UNKNOWN_ERROR here, on purpose.
const DAPP_DIVERGENCES: [&str; 2] = ["a reason naming another error", "a reason naming a chain"];

fn rows() -> Vec<Value> {
    let rows: Vec<Value> = include_str!("fixtures/extension-node-rejection.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(rows.iter().all(|row| row["block"] == "rejection"));
    rows
}

#[test]
fn reason_and_sentence_match_the_extension() {
    for row in rows() {
        let name = row["name"].as_str().unwrap();
        let body = json!({"jsonrpc": "2.0", "id": 7, "error": row["error"]}).to_string();
        let Some(Answer::Error { code, reason, .. }) = answer(&body, 7) else {
            panic!("{name}: not read as an error");
        };
        // The rows are a write's (`withRpcWrite`): an error without a numeric code is an unknown
        // outcome, judged `Indeterminate`, so no reason reaches the failure. A fee estimate is
        // not guarded, in either wallet, and keeps it.
        let refused = write(
            Some(Answer::Error {
                code,
                text: String::new(),
                reason: None,
            }),
            &Felt::ONE,
        ) == WriteAnswer::NodeError;
        let reason = reason.filter(|_| refused);
        assert_eq!(reason.as_deref(), row["reason"].as_str(), "{name}");
        let sentence = reason.as_deref().map(network_rejection_message);
        assert_eq!(sentence.as_deref(), row["sentence"].as_str(), "{name}");
    }
}

#[test]
fn a_dapp_sees_the_generic_failure_as_in_the_extension() {
    let generic = WalletRpcError::unknown_error();
    let generic = json!({"code": generic.code, "message": generic.message});
    for row in rows() {
        let name = row["name"].as_str().unwrap();
        if DAPP_DIVERGENCES.contains(&name) {
            assert_ne!(row["dapp"], generic, "{name}: no longer a divergence");
        } else {
            assert_eq!(row["dapp"], generic, "{name}");
        }
    }
}

const BALANCE: &str = "Insufficient account balance";

fn refusal(message: &str) -> Value {
    json!({"error": {"code": 54, "message": message, "data": {"revert_error": "visit https://x"}}})
}

#[test]
fn the_review_keeps_the_nodes_reason_for_its_fee() {
    let host = Host::new();
    let mut node = Node::sepolia(true);
    let mut plan = transfer_plan(&host, ACCOUNT_1);
    let first = plan.advance(&host, StepReply::Start).unwrap();
    let estimate = run_until(&mut plan, &host, &mut node, first, |m, _| {
        m == "starknet_estimateFee"
    });
    let step = plan
        .advance(&host, reply(parts(&estimate).0, &refusal(BALANCE)))
        .unwrap();
    assert_eq!(
        run_until(&mut plan, &host, &mut node, step, never),
        SendStep::Review
    );
    let review = plan.current_review().unwrap();
    assert!(review.fee_estimate_failed && !review.can_confirm);
    assert_eq!(review.fee_rejection.as_deref(), Some(BALANCE));
}

#[test]
fn a_review_without_a_reason_has_none() {
    let host = Host::new();
    let mut node = Node::sepolia(true);
    let plan = reviewed(&host, &mut node, ACCOUNT_1);
    assert_eq!(plan.current_review().unwrap().fee_rejection, None);
}

#[test]
fn a_refused_estimate_at_confirm_carries_the_reason() {
    let host = Host::new();
    let mut node = Node::sepolia(true);
    let mut plan = reviewed(&host, &mut node, ACCOUNT_1);
    let step = plan.advance(&host, StepReply::Confirm).unwrap();
    let estimate = run_until(&mut plan, &host, &mut node, step, |m, _| {
        m == "starknet_estimateFee"
    });
    let failed = failure(
        plan.advance(
            &host,
            reply(parts(&estimate).0, &refusal("Fee below minimum")),
        )
        .unwrap(),
    );
    assert_eq!(failed.code, Code::NodeError);
    assert_eq!(failed.detail.as_deref(), Some("Fee below minimum"));
}

fn write_answer(error: Value) -> starknet_wallet_core::send::types::SendFailure {
    let host = Host::new();
    let mut node = Node::sepolia(true);
    let mut plan = reviewed(&host, &mut node, ACCOUNT_1);
    let step = plan.advance(&host, StepReply::Confirm).unwrap();
    let write = run_until(&mut plan, &host, &mut node, step, |_, w| w);
    failure(plan.advance(&host, reply(parts(&write).0, &error)).unwrap())
}

#[test]
fn a_refused_write_carries_the_reason_and_nothing_else_does() {
    let failed = write_answer(refusal("Invalid transaction nonce"));
    assert_eq!(failed.code, Code::NodeError);
    assert_eq!(failed.detail.as_deref(), Some("Invalid transaction nonce"));
    // Not a node limit: the fixed failure, no text.
    let failed = write_answer(refusal("Account validation failed"));
    assert_eq!((failed.code, failed.detail), (Code::NodeError, None));
    // No integer code: outcome unknown, so no node reason either.
    let failed = write_answer(json!({"error": {"message": BALANCE}}));
    assert_eq!(
        (failed.code, failed.detail),
        (Code::SubmissionIndeterminate, None)
    );
}
