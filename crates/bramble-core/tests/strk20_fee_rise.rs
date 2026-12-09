//! Audit L7 for a proof-bearing batch: a submit re-estimate above the reviewed fee signs
//! nothing and returns the plan to review still holding its scope claim, so the next Confirm
//! waits again under the same claim and signs the higher figure.

use serde_json::Value;
use starknet_wallet_core::send::types::{SendStep, StepReply};

use crate::plan_support::Host;
use crate::strk20_invoke_parity::{reply, rpc};
use crate::strk20_maturity_plan::{line, method, recorded, reviewed, scope, to_write};

fn doubled(mut answer: Value) -> Value {
    for entry in answer["result"].as_array_mut().unwrap() {
        for key in ["l1_gas_price", "l2_gas_price", "l1_data_gas_price"] {
            let price = u128::from_str_radix(&entry[key].as_str().unwrap()[2..], 16).unwrap();
            entry[key] = format!("{:#x}", price * 2).into();
        }
    }
    answer
}

#[test]
fn a_rising_fee_returns_a_proof_batch_to_review_under_its_claim() {
    let (host, line) = (Host::new(), line());
    let scope = scope(&host, &line);
    let mut plan = reviewed(&host, &host, &line);
    let mut step = plan.advance(&host, StepReply::Confirm).unwrap();
    while let SendStep::Rpc { .. } = &step {
        let (id, body) = rpc(&step);
        let mut answer = recorded(&line, "submit", body);
        if method(&step) == "starknet_estimateFee" {
            answer = doubled(answer);
        }
        step = plan.advance(&host, reply(id, &answer)).unwrap();
    }
    assert_eq!(step, SendStep::Review);
    assert!(plan.current_review().unwrap().fee_increased);
    assert_eq!(plan.signatures_made(), 0);
    assert!(host.live.is_live(&scope));
    // Confirmed again at the higher figure, the recorded (lower) estimate signs.
    let step = plan.advance(&host, StepReply::Confirm).unwrap();
    to_write(&mut plan, &host, &line, step);
    assert_eq!(plan.signatures_made(), 1);
    plan.close();
    assert!(!host.live.is_live(&scope));
}
