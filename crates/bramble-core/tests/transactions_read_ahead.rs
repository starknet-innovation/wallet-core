//! `Plan::read_ahead`: posting the next reads beside a step changes how many round trips a send
//! waits for, and nothing else. The extension's captures are replayed with it on: the same calls
//! judged in the same order, the same refusals, the same signed hashes.

use crate::plan_support;

use plan_support::ahead::{body, AHEAD, ROUNDS};
use plan_support::*;
use serde_json::{json, Value};
use starknet_wallet_core::rpc::{Request, Response};
use starknet_wallet_core::send::plan::Plan;
use starknet_wallet_core::send::types::{SendError, SendStep, StepReply};

fn sent(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

fn methods(reads: &[Request]) -> Vec<String> {
    let method = |read: &Request| sent(&read.body)["method"].as_str().unwrap().to_string();
    reads.iter().map(method).collect()
}

fn answered(read: &Request, recorded: &Value) -> Response {
    Response {
        id: read.id,
        body: body(read.id, recorded),
    }
}

fn step_id(step: &SendStep, method: &str) -> u64 {
    let SendStep::Rpc { id, body, .. } = step else {
        panic!("{step:?}");
    };
    assert_eq!(sent(body)["method"], method);
    *id
}

/// The capture's first transfer from an account that was already deployed at review.
fn deployed(name: &str) -> Value {
    let capture = capture(name);
    let mut scenarios = capture["scenarios"].as_array().unwrap().iter();
    scenarios
        .find(|s| s["flow"] == "transfer" && s["reviewedDeploymentFee"].is_null())
        .unwrap()
        .clone()
}

/// That scenario's plan, started: its chain step is out.
fn started(name: &str, family: &str) -> (Plan, Host, SendStep, Value) {
    let scenario = deployed(name);
    let host = Host::new();
    let mut plan = plan(&scenario, account(&scenario, family, host.public_key()));
    let step = plan.advance(&host, StepReply::Start).unwrap();
    (plan, host, step, scenario)
}

fn chain(scenario: &Value) -> Value {
    json!({"result": starknet_wallet_core::felt::canonical(&network(scenario).chain_id())})
}

#[test]
fn the_extension_captures_hold_when_reading_ahead() {
    AHEAD.set(true);
    crate::transactions_plan_parity::plans_match_the_extension_wire_captures();
}

#[test]
fn every_refused_account_is_refused_the_same_when_reading_ahead() {
    AHEAD.set(true);
    crate::transactions_refusal_parity::accounts_the_extension_refuses_are_refused_before_signing();
}

/// Round trips from Start to Broadcast, one step at a time and reading ahead.
fn rounds(scenario: &Value, family: &str) -> (u32, u32) {
    let count = |ahead: bool| {
        AHEAD.set(ahead);
        ROUNDS.set(0);
        run(scenario, family);
        ROUNDS.get()
    };
    (count(false), count(true))
}

#[test]
fn a_send_waits_for_fewer_round_trips() {
    for (name, family, expected) in [
        ("wire", "openzeppelin", (10, 7)),
        ("argent", "argent", (18, 8)),
        ("braavos", "braavos", (14, 8)),
    ] {
        assert_eq!(rounds(&deployed(name), family), expected, "{name}");
    }
}

#[test]
fn no_account_address_is_offered_before_the_chain_is_proved() {
    for (name, family, offered) in [
        ("wire", "openzeppelin", &[][..]),
        ("argent", "argent", &["starknet_blockHashAndNumber"][..]),
        ("braavos", "braavos", &["starknet_blockHashAndNumber"][..]),
    ] {
        let (mut plan, _host, _step, _) = started(name, family);
        let reads = plan.read_ahead();
        assert_eq!(methods(&reads), offered, "{name}");
        assert!(reads
            .iter()
            .all(|read| sent(&read.body)["params"] == json!([])));
    }
}

/// Ready's review up to its class read, with that read's id and what was offered beside it.
fn at_class(
    plan: &mut Plan,
    host: &Host,
    step: &SendStep,
    scenario: &Value,
) -> (u64, Vec<Request>) {
    let id = step_id(step, "starknet_chainId");
    let reads = plan.read_ahead();
    let block = answered(
        &reads[0],
        &json!({"result": {"block_hash": "0xb7aa05", "block_number": 1}}),
    );
    let step = plan
        .advance_with(host, reply(id, &chain(scenario)), vec![block])
        .unwrap();
    (step_id(&step, "starknet_getClassHashAt"), plan.read_ahead())
}

#[test]
fn a_block_miss_on_any_read_pins_again_and_drops_the_rest() {
    let (mut plan, host, step, scenario) = started("argent", "argent");
    let review = review_calls(&scenario);
    let class = review
        .iter()
        .find(|e| e["method"] == "starknet_getClassHashAt")
        .unwrap()["reply"]
        .clone();
    let (id, reads) = at_class(&mut plan, &host, &step, &scenario);
    assert_eq!(
        methods(&reads),
        [
            "starknet_call",
            "starknet_call",
            "starknet_call",
            "starknet_getNonce"
        ]
    );
    let missed = json!({"error": {"code": 24, "message": "Block not found"}});
    let owner = json!({"result": [starknet_wallet_core::felt::canonical(&host.public_key())]});
    let zero = json!({"result": ["0x0"]});
    let replies = [&owner, &missed, &zero, &json!({"result": "0x5"})];
    let replies = reads.iter().zip(replies).map(|(r, a)| answered(r, a));
    let step = plan
        .advance_with(&host, reply(id, &class), replies.collect())
        .unwrap();
    let id = step_id(&step, "starknet_blockHashAndNumber");
    assert!(plan.read_ahead().is_empty());
    // The dropped replies stay dropped: at the same block the class is read again.
    let block = json!({"result": {"block_hash": "0xb7aa05", "block_number": 1}});
    let step = plan.advance(&host, reply(id, &block)).unwrap();
    let id = step_id(&step, "starknet_getClassHashAt");
    let step = plan.advance(&host, reply(id, &class)).unwrap();
    step_id(&step, "starknet_call");
}

#[test]
fn a_read_that_failed_is_asked_for_as_a_step() {
    let (mut plan, host, step, scenario) = started("argent", "argent");
    let id = step_id(&step, "starknet_chainId");
    assert_eq!(plan.read_ahead().len(), 1);
    let step = plan
        .advance_with(&host, reply(id, &chain(&scenario)), Vec::new())
        .unwrap();
    step_id(&step, "starknet_blockHashAndNumber");
}

#[test]
fn a_reply_that_was_not_offered_closes_the_plan() {
    let block = json!({"result": {"block_hash": "0xb7aa05", "block_number": 1}});
    type Bad = fn(&Request, &Value) -> Vec<Response>;
    let cases: [Bad; 2] = [
        |read, block| {
            vec![Response {
                id: read.id + 1,
                body: body(read.id + 1, block),
            }]
        },
        |read, block| vec![answered(read, block), answered(read, block)],
    ];
    for bad in cases {
        let (mut plan, host, step, scenario) = started("argent", "argent");
        let id = step_id(&step, "starknet_chainId");
        let read = plan.read_ahead().remove(0);
        let chain = reply(id, &chain(&scenario));
        assert_eq!(
            plan.advance_with(&host, chain, bad(&read, &block)),
            Err(SendError::OutOfOrder)
        );
        assert!(plan.read_ahead().is_empty());
        assert_eq!(
            plan.advance(&host, StepReply::Start),
            Err(SendError::PlanClosed)
        );
    }
}

#[test]
fn a_reply_carrying_another_id_is_judged_unreadable() {
    let (mut plan, host, step, scenario) = started("argent", "argent");
    let id = step_id(&step, "starknet_chainId");
    let read = plan.read_ahead().remove(0);
    let block = json!({"result": {"block_hash": "0xb7aa05", "block_number": 1}});
    let swapped = Response {
        id: read.id,
        body: body(id, &block),
    };
    let step = plan
        .advance_with(&host, reply(id, &chain(&scenario)), vec![swapped])
        .unwrap();
    assert_eq!(step, SendStep::Review);
    assert!(!plan.current_review().unwrap().can_confirm);
}

/// An account seen undeployed at submit but deployed by the time the plan would deploy it goes
/// straight to its invoke. The nonce read beside that last class read is offered for the
/// deployment only: the one the invoke is signed with is still asked for on its own.
#[test]
fn the_nonce_an_invoke_is_signed_with_is_never_read_ahead() {
    let wire = capture("wire");
    let scenario = (wire["scenarios"].as_array().unwrap().iter())
        .find(|s| s["name"] == "undeployed-SN_SEPOLIA")
        .unwrap();
    let host = Host::new();
    let mut plan = plan(
        scenario,
        account(scenario, "openzeppelin", host.public_key()),
    );
    let step = plan.advance(&host, StepReply::Start).unwrap();
    let step = drive(&mut plan, &host, step, &review_calls(scenario), scenario);
    assert_eq!(step, SendStep::Review);
    let mut step = plan.advance(&host, StepReply::Confirm).unwrap();
    let mut estimated = false;
    for exchange in phase(scenario, "submit") {
        let method = exchange["method"].as_str().unwrap().to_string();
        let id = step_id(&step, &method);
        if estimated {
            assert_eq!(method, "starknet_getClassHashAt");
            let reads = plan.read_ahead();
            assert_eq!(methods(&reads), ["starknet_getNonce"]);
            let nonce = answered(&reads[0], &json!({"result": "0x7"}));
            let step = plan
                .advance_with(&host, reply(id, &json!({"result": OZ_CLASS})), vec![nonce])
                .unwrap();
            assert_ne!(step_id(&step, "starknet_getNonce"), reads[0].id);
            assert_eq!(plan.signatures_made(), 0);
            return;
        }
        estimated = method == "starknet_estimateFee";
        step = plan.advance(&host, reply(id, &exchange["reply"])).unwrap();
    }
    panic!("the plan never read the class again");
}

#[cfg(feature = "testing")]
#[test]
fn a_multisigs_invoke_holds_when_reading_ahead() {
    use crate::dapp_multisig_invoke as multisig;
    AHEAD.set(true);
    multisig::a_one_signer_multisig_submits_the_batch_signed_by_its_member();
    multisig::a_one_signer_plan_signs_nothing_once_the_chain_needs_two_signers();
    multisig::a_one_signer_plan_signs_nothing_when_the_member_left_the_signers();
}
