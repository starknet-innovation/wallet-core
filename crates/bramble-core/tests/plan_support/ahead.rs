//! Reading ahead in the plan drivers: with `AHEAD` set, a test's every step also answers what
//! `Plan::read_ahead` offers, so a suite written for the serial wire runs again in parallel.

use std::cell::Cell;

use serde_json::{json, Value};
use starknet_wallet_core::rpc::Response;
use starknet_wallet_core::send::plan::Plan;
use starknet_wallet_core::send::types::{SendStep, StepReply};

use super::{reply, Host};

thread_local! {
    /// Whether this test's drivers read ahead.
    pub static AHEAD: Cell<bool> = const { Cell::new(false) };
    /// Round trips made: one per RPC step, whatever was posted beside it.
    pub static ROUNDS: Cell<u32> = const { Cell::new(0) };
}

/// `recorded` as the body of the reply to `id`.
pub fn body(id: u64, recorded: &Value) -> String {
    match reply(id, recorded) {
        StepReply::Rpc { body, .. } => body,
        other => panic!("{other:?}"),
    }
}

/// `Plan::advance`, reading ahead when `AHEAD` is set: an offered read that is the next recorded
/// exchange gets its reply, any other an error the plan must never look at.
pub fn advance(
    plan: &mut Plan,
    host: &Host,
    reply: StepReply,
    expected: &[Value],
    next: &mut usize,
) -> SendStep {
    ROUNDS.set(ROUNDS.get() + 1);
    if !AHEAD.get() {
        return plan.advance(host, reply).unwrap();
    }
    let mut reads = Vec::new();
    for read in plan.read_ahead() {
        let sent: Value = serde_json::from_str(&read.body).unwrap();
        let recorded = expected.get(*next).filter(|exchange| {
            let params = match &exchange["params"] {
                Value::Null => json!([]),
                params => params.clone(),
            };
            exchange["method"] == sent["method"] && params == sent["params"]
        });
        let answer = match recorded {
            Some(exchange) => {
                *next += 1;
                exchange["reply"].clone()
            }
            None => json!({"error": {"code": -32000, "message": "never asked for"}}),
        };
        reads.push(Response {
            id: read.id,
            body: body(read.id, &answer),
        });
    }
    plan.advance_with(host, reply, reads).unwrap()
}
