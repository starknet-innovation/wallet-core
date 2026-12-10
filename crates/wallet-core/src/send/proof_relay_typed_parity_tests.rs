//! The paymaster's typed-data route as the extension recorded it
//! (`extension-strk20-typed-relay.jsonl`, bramble-core's fixtures): the
//! `invoke_and_apply_action` quote request, every reply `buildStrk20PaymasterPlan` accepts or
//! refuses, and the signed `paymaster_executeTransaction` bodies.
//!
//! Departures: the extension's JSON-RPC id is `"bramble-strk20"` (ours is a number, swapped
//! before comparing); the extension spells the small felts of a multisig aggregate in decimal
//! (`"2"`, `"0"`), which the paymaster's schema does not take, where this core writes canonical hex.

use serde_json::{json, Value};

use super::*;
use crate::dapp::budget::JsonBudget;
use crate::{js, stark_signature_is_valid, NetworkId};

const LINES: &str =
    include_str!("../../../bramble-core/tests/fixtures/extension-strk20-typed-relay.jsonl");
const BUDGET: JsonBudget = JsonBudget {
    max_array_length: 1024,
    max_bytes: 64 * 1024,
    max_depth: 16,
    max_nodes: 4096,
    max_object_keys: 256,
    max_string_length: 4096,
};

fn lines() -> impl Iterator<Item = Value> {
    LINES
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
}

fn case(name: &str) -> Value {
    lines()
        .find(|line| line["case"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

fn f(value: &Value) -> Felt {
    felt::parse(value.as_str().unwrap()).unwrap()
}

fn felts(value: &Value) -> Vec<Felt> {
    value.as_array().unwrap().iter().map(f).collect()
}

fn call(value: &Value) -> Call {
    Call {
        contract_address: f(&value["contractAddress"]),
        entrypoint: value["entrypoint"].as_str().unwrap().into(),
        calldata: felts(&value["calldata"]),
    }
}

fn proof(value: &Value) -> Proof {
    Proof {
        data: value["data"].as_str().unwrap().into(),
        output: felts(&value["output"]),
        proof_facts: felts(&value["proof_facts"]),
    }
}

/// The extension's body with our numeric id.
fn with_id(mut body: Value, id: u64) -> Value {
    body["id"] = json!(id);
    body
}

struct Parties {
    single: Felt,
    multisig: Felt,
    pool: Felt,
    strk: Felt,
    fee: u128,
    now: u64,
}

fn parties() -> Parties {
    let line = case("parties");
    Parties {
        single: f(&line["single"]),
        multisig: f(&line["multisig"]["address"]),
        pool: f(&line["pool"]),
        strk: f(&line["strk"]),
        fee: u128::try_from(f(&line["poolFee"])).unwrap(),
        now: line["nowSeconds"].as_u64().unwrap(),
    }
}

fn judged(line: &Value, p: &Parties) -> Result<(FeeWithdrawal, RelayAuthorization), QuoteRefusal> {
    let approvals: Vec<Call> = line["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .map(call)
        .collect();
    let reply = with_id(line["exchanges"][0]["reply"].clone(), 9);
    judge_quote_with_approvals(
        9,
        200,
        reply.to_string().as_bytes(),
        p.single,
        p.strk,
        FeeBound::Exact(p.fee),
        &Approvals {
            calls: &approvals,
            network: NetworkId::Mainnet,
            now: p.now,
        },
    )
}

#[test]
fn the_quote_request_with_approvals_is_the_extensions() {
    let p = parties();
    let line = case("quote-typed-v2");
    let approvals: Vec<Call> = line["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .map(call)
        .collect();
    let body = quote_body_with_approvals(9, &p.pool, &p.strk, &p.single, &approvals);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        with_id(line["exchanges"][0]["body"].clone(), 9)
    );
}

#[test]
fn every_typed_quote_is_judged_as_the_extension_judges_it() {
    let p = parties();
    let mut seen = 0;
    for line in lines().filter(|line| line["case"].as_str().unwrap().starts_with("quote-typed-")) {
        let name = line["case"].as_str().unwrap();
        let verdict = judged(&line, &p);
        match line["verdict"].get("ok") {
            Some(plan) => {
                let (fee, authorization) = verdict.unwrap_or_else(|_| panic!("{name}: refused"));
                assert_eq!(fee.amount, p.fee, "{name}");
                assert_eq!(fee.recipient, f(&plan["feeAction"]["recipient"]), "{name}");
                assert_eq!(authorization.typed_data(), &plan["typedData"], "{name}");
                let review = &plan["authorization"];
                assert_eq!(authorization.caller(), f(&review["caller"]), "{name}");
                assert_eq!(
                    Felt::from(authorization.execute_after()),
                    f(&review["executeAfter"]),
                    "{name}"
                );
                assert_eq!(
                    Felt::from(authorization.execute_before()),
                    f(&review["executeBefore"]),
                    "{name}"
                );
                assert_eq!(
                    authorization.public_call_count() as u64,
                    review["publicCallCount"].as_u64().unwrap(),
                    "{name}"
                );
                let typed = js::json::parse(&plan["typedData"].to_string()).unwrap();
                assert_eq!(
                    relay_typed_hash(
                        &typed,
                        &p.single,
                        NetworkId::Mainnet,
                        &authorization.message_hash(),
                        &BUDGET
                    ),
                    Some(authorization.message_hash()),
                    "{name}"
                );
            }
            None => assert!(verdict.is_err(), "{name}: accepted"),
        }
        seen += 1;
    }
    assert_eq!(seen, 13);
}

#[test]
fn a_typed_reply_to_a_quote_without_approvals_is_refused() {
    let p = parties();
    let reply = with_id(case("quote-typed-v2")["exchanges"][0]["reply"].clone(), 9);
    assert_eq!(
        judge_quote(
            9,
            200,
            reply.to_string().as_bytes(),
            p.single,
            p.strk,
            FeeBound::Exact(p.fee)
        )
        .err(),
        Some(QuoteRefusal::InvalidReply)
    );
}

#[test]
fn a_single_signers_submit_body_is_the_extensions() {
    let p = parties();
    let line = case("submit-typed-single");
    let plan = &line["plan"];
    let sent = &line["exchanges"][0]["body"];
    let invoke = &sent["params"]["transaction"]["invoke"];
    let hash = f(&line["signedHashes"][0]);
    let typed = js::json::parse(&plan["typedData"].to_string()).unwrap();
    assert_eq!(
        relay_typed_hash(&typed, &p.single, NetworkId::Mainnet, &hash, &BUDGET),
        Some(hash)
    );
    // A stored hash the typed data does not hash to is never signed.
    assert_eq!(
        relay_typed_hash(
            &typed,
            &p.single,
            NetworkId::Mainnet,
            &(hash + Felt::ONE),
            &BUDGET
        ),
        None
    );
    // Any other chain or account hashes differently, so it is refused.
    assert_eq!(
        relay_typed_hash(&typed, &p.single, NetworkId::Sepolia, &hash, &BUDGET),
        None
    );
    assert_eq!(
        relay_typed_hash(&typed, &p.multisig, NetworkId::Mainnet, &hash, &BUDGET),
        None
    );
    let signer = f(&case("parties")["signers"][0]["publicKey"]);
    let signature = felts(&invoke["signature"]);
    assert!(stark_signature_is_valid(
        &signer,
        &hash,
        &signature[0],
        &signature[1]
    ));
    let review = &plan["authorization"];
    // The window signed within is the typed data's own: the plan's reviewed one.
    let window = typed_window(&typed).unwrap();
    assert_eq!(
        (window.execute_after, window.execute_before),
        (
            u64::try_from(f(&review["executeAfter"])).unwrap(),
            u64::try_from(f(&review["executeBefore"])).unwrap()
        )
    );
    let sign = |now, stored: &Felt| {
        SignedInvoke::sign(
            p.single,
            NetworkId::Mainnet,
            &typed,
            stored,
            now,
            &BUDGET,
            |signed: &Felt| {
                assert_eq!(*signed, hash);
                Ok::<_, ()>(signature.clone())
            },
        )
        .unwrap()
    };
    // `signedPublicInvoke`: ten seconds must remain (the extension refuses at 591 of 600).
    assert_eq!(sign(p.now + 591, &hash).err(), Some(SignRefusal::Window));
    assert!(sign(p.now + 590, &hash).is_ok());
    assert_eq!(
        sign(p.now, &(hash + Felt::ONE)).err(),
        Some(SignRefusal::Hash)
    );
    let signed = sign(p.now, &hash).unwrap();
    assert_eq!(signed.typed_data, plan["typedData"]);
    let body = execute_body_with_invoke(
        9,
        &p.pool,
        &p.strk,
        &call(&line["call"]),
        &proof(&line["proof"]),
        Some(&signed),
    )
    .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        with_id(sent.clone(), 9)
    );
    // The refusals before any body: a window under ten seconds, and a locked wallet.
    assert!(case("submit-typed-window-closing")["exchanges"]
        .as_array()
        .unwrap()
        .iter()
        .all(|exchange| exchange["body"]["method"] != "paymaster_executeTransaction"));
    assert_eq!(
        case("submit-typed-locked")["verdict"]["error"],
        json!("wallet locked")
    );
}

#[test]
fn a_multisig_submit_body_carries_the_aggregate_in_canonical_hex() {
    let p = parties();
    let line = case("relay-submit-aggregate");
    let relay = &case("relay-merged-ready")["ready"];
    let sent = line["exchanges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|exchange| exchange["body"]["method"] == "paymaster_executeTransaction")
        .unwrap()["body"]
        .clone();
    let invoke = &sent["params"]["transaction"]["invoke"];
    // starknet.js's decimal `"2"` and `"0"` among the hex.
    let signature = invoke["signature"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            let text = item.as_str().unwrap();
            felt::parse(text).unwrap_or_else(|| Felt::from_dec_str(text).unwrap())
        })
        .collect();
    let signed = SignedInvoke {
        user_address: p.multisig,
        typed_data: relay["typedData"].clone(),
        signature,
    };
    let body = execute_body_with_invoke(
        9,
        &p.pool,
        &p.strk,
        &call(&relay["call"]),
        &proof(&relay["proof"]),
        Some(&signed),
    )
    .unwrap();
    let mut expected = with_id(sent.clone(), 9);
    let canonical: Vec<String> = signed.signature.iter().map(felt::canonical).collect();
    assert_ne!(
        expected["params"]["transaction"]["invoke"]["signature"],
        json!(canonical)
    );
    expected["params"]["transaction"]["invoke"]["signature"] = json!(canonical);
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
}

#[test]
fn typed_data_over_no_calls_binds_nothing() {
    let p = parties();
    let line = case("quote-typed-v2");
    let typed = &line["exchanges"][0]["reply"]["result"]["typed_data"];
    let mut empty = typed.clone();
    empty["message"]["Calls"] = json!([]);
    let with = |typed: &Value, calls: &[Call]| {
        bind_typed_data(
            typed,
            p.single,
            &Approvals {
                calls,
                network: NetworkId::Mainnet,
                now: p.now,
            },
        )
        .is_some()
    };
    let approvals: Vec<Call> = line["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .map(call)
        .collect();
    assert!(with(typed, &approvals));
    // An execution of no calls authorizes nothing, even when it hashes the same.
    assert!(!with(&empty, &[]));
}
