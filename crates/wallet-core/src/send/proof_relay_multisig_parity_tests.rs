//! A multisig's frozen relay request, as the extension recorded it
//! (`extension-strk20-multisig.jsonl`, bramble-core's fixtures): the claim slots journaled before
//! handoff, the exact `paymaster_executeTransaction` body, and the relay's answer read back.
//!
//! The extension spells the JSON-RPC id `"bramble-strk20"`; ours is a per-session number, so only
//! the id is swapped before comparing.

use serde_json::{json, Value};

use super::super::proof_relay_slots::spend_claim_slots;
use super::*;

fn case(name: &str) -> Value {
    include_str!("../../../bramble-core/tests/fixtures/extension-strk20-multisig.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|line| line["case"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

fn f(value: &Value) -> Felt {
    felt::parse(value.as_str().unwrap()).unwrap()
}

fn felts(value: &Value) -> Vec<Felt> {
    value.as_array().unwrap().iter().map(f).collect()
}

fn withdrawal(value: &Value) -> FeeWithdrawal {
    FeeWithdrawal {
        token: f(&value["token"]),
        recipient: f(&value["recipient"]),
        amount: u128::try_from(f(&value["amount"])).unwrap(),
    }
}

/// The relay's fee, and for an unshield the person's own withdrawal (`request`).
fn spend(relay: &Value) -> (FeeWithdrawal, Option<FeeWithdrawal>) {
    let unshield = (relay["request"]["kind"] == "withdraw").then(|| withdrawal(&relay["request"]));
    (withdrawal(&relay["feeAction"]), unshield)
}

fn call_and_proof(relay: &Value) -> (Call, Proof) {
    let call = Call {
        contract_address: f(&relay["call"]["contractAddress"]),
        entrypoint: relay["call"]["entrypoint"].as_str().unwrap().into(),
        calldata: felts(&relay["call"]["calldata"]),
    };
    let proof = Proof {
        data: relay["proof"]["data"].as_str().unwrap().into(),
        output: felts(&relay["proof"]["output"]),
        proof_facts: felts(&relay["proof"]["proof_facts"]),
    };
    (call, proof)
}

#[test]
fn the_claim_slots_are_the_extensions() {
    for kind in ["transfer", "withdraw"] {
        let ready = case(&format!("relay-ready-{kind}"));
        let relay = &ready["relay"];
        let (fee, unshield) = spend(relay);
        let slots = spend_claim_slots(&felts(&relay["call"]["calldata"]), fee, unshield).unwrap();
        assert_eq!(slots, felts(&ready["relayClaimSlots"]), "{kind}");
    }
}

#[test]
fn the_execute_body_and_its_answer_are_the_extensions() {
    for kind in ["transfer", "withdraw"] {
        let relay = case(&format!("relay-ready-{kind}"))["relay"].clone();
        let sent = case(&format!("submit-ready-{kind}"));
        let [.., execute] = sent["exchanges"].as_array().unwrap().as_slice() else {
            panic!("no execute exchange");
        };
        assert_eq!(execute["to"], "paymaster");
        let (call, proof) = call_and_proof(&relay);
        let (fee, _) = spend(&relay);
        let body = execute_body(17, &call.contract_address, &fee.token, &call, &proof).unwrap();
        let mut expected = execute["body"].clone();
        expected["id"] = json!(17);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            expected,
            "{kind}"
        );

        let mut reply = execute["reply"].clone();
        reply["id"] = json!(17);
        assert_eq!(
            judge_execute(17, 200, reply.to_string().as_bytes()),
            Some(f(&sent["response"]["transactionHash"])),
            "{kind}"
        );
    }
}
