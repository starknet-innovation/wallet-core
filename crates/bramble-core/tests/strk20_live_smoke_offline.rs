//! The live smoke harness (`strk20_live_smoke`) run offline: the same `run` over a stub transport
//! that answers from recorded jobs of `fixtures/extension-strk20-jobs.jsonl`, with the recorded
//! random bytes. The dev wallet is the repository's published parity phrase (no funds), whose
//! OpenZeppelin account 0 is the account those jobs ran for, so the discovery bodies the harness
//! derives must equal the recorded ones byte for byte: the viewing key is the wallet's.
//!
//! The recorded jobs are mainnet's, so these runs also carry the mainnet acknowledgement.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use std::collections::{BTreeMap, HashMap, VecDeque};

use serde_json::{json, Value};
use starknet_wallet_core::accounts::Ladder;
use starknet_wallet_core::send::fees::{Bound, Bounds};
use starknet_wallet_core::send::sign;
use starknet_wallet_core::{account_key, felt, Felt, NetworkId};

use crate::common::{live, PHRASE};
use crate::plan_support::OZ_CLASS;
use crate::strk20_job_parity::stream;
use crate::strk20_live_smoke::*;
use crate::strk20_support::{bind_scripted_reply, proof_jobs};

fn job(id: &str) -> Value {
    proof_jobs()
        .into_iter()
        .find(|job| job["id"] == id)
        .unwrap()
}

/// The environment a person would set to run `job` live.
fn env_for(job: &Value) -> HashMap<&'static str, String> {
    let inputs = &job["inputs"];
    let text = |key: &str| inputs[key].as_str().unwrap().to_owned();
    let mut env = HashMap::from([
        (NETWORK, "SN_MAIN".to_owned()),
        (MAINNET_ACK, MAINNET_ACK_TEXT.to_owned()),
        (POOL, text("pool")),
        (DISCOVERY_URL, text("discoveryUrl")),
        (PROVER_URL, text("proverUrl")),
        (RPC_URL, text("rpcUrl")),
        (MNEMONIC, PHRASE.to_owned()),
        (ADDRESS, text("account")),
        (SEND_VIEWING_KEY, SEND_TEXT.to_owned()),
    ]);
    let deposit = inputs["actions"].as_array().unwrap().first();
    let job = match (inputs["builder"].as_str().unwrap(), deposit) {
        ("registration", None) => "register",
        ("activate", Some(_)) => "register-deposit",
        (_, Some(_)) => "deposit",
        other => panic!("not a smoke job: {other:?}"),
    };
    env.insert(JOB, job.to_owned());
    if let Some(deposit) = deposit {
        env.insert(TOKEN, deposit["token"].as_str().unwrap().to_owned());
        env.insert(AMOUNT, deposit["amount"].as_str().unwrap().to_owned());
    }
    env
}

/// Answers from one recorded job: the latest block as its proving block plus 10, then each URL's
/// recorded replies in order. A discovery body must be the recorded one.
struct Stub {
    proving_block: u64,
    corrupt_facts: bool,
    recorded: BTreeMap<String, VecDeque<Value>>,
    /// `(url, body length)` of every request, in order.
    calls: Vec<(String, usize)>,
    slept: Vec<u64>,
    /// The methods Stage B's node answered, in order.
    stage_b: Vec<String>,
}

impl Stub {
    fn new(job: &Value) -> Self {
        let mut recorded: BTreeMap<String, VecDeque<Value>> = BTreeMap::new();
        for request in job["requests"].as_array().unwrap() {
            let url = request["url"].as_str().unwrap().to_owned();
            recorded.entry(url).or_default().push_back(request.clone());
        }
        Self {
            proving_block: job["inputs"]["provingBlock"].as_u64().unwrap(),
            corrupt_facts: false,
            recorded,
            calls: Vec::new(),
            slept: Vec::new(),
            stage_b: Vec::new(),
        }
    }

    fn empty() -> Self {
        Self {
            proving_block: 0,
            corrupt_facts: false,
            recorded: BTreeMap::new(),
            calls: Vec::new(),
            slept: Vec::new(),
            stage_b: Vec::new(),
        }
    }

    fn unused(&self) -> usize {
        self.recorded.values().map(VecDeque::len).sum()
    }
}

impl Transport for Stub {
    fn post(&mut self, url: &str, body: &[u8], _: u64, _: u64) -> Option<(u16, Vec<u8>)> {
        self.calls.push((url.to_owned(), body.len()));
        let text = std::str::from_utf8(body).unwrap();
        let rpc: Option<Value> = serde_json::from_str(text)
            .ok()
            .filter(|value: &Value| value.get("jsonrpc").is_some());
        if let Some(rpc) = rpc
            .as_ref()
            .filter(|rpc| rpc["method"] == "starknet_blockNumber")
        {
            let reply = serde_json::json!({
                "jsonrpc": "2.0", "id": rpc["id"], "result": self.proving_block + 10,
            });
            return Some((200, reply.to_string().into_bytes()));
        }
        let Some(recorded) = self.recorded.get_mut(url).and_then(VecDeque::pop_front) else {
            // Past the job's recorded requests: Stage B's node.
            let reply = stage_b_node(&rpc?)?;
            self.stage_b.push(reply.0.clone());
            return Some((200, reply.1.into_bytes()));
        };
        let route = recorded["route"].as_str().unwrap();
        if matches!(route, "outgoing" | "incoming") {
            // Not `assert_eq!`: a failure must not print a body, which holds the viewing key.
            let same = text == recorded["body"].as_str().unwrap();
            assert!(same, "the {route} body is not the recorded one");
        }
        let reply = &recorded["reply"];
        let mut body = reply["body"].as_str().unwrap().to_owned();
        if let Some(rpc) = &rpc {
            // The job's JSON-RPC id, as the node would echo it.
            let mut value: Value = serde_json::from_str(&body).unwrap();
            value["id"] = rpc["id"].clone();
            if route == "prover" {
                bind_scripted_reply(&mut value, self.proving_block);
                if self.corrupt_facts && value.get("result").is_some() {
                    value["result"]["proof_facts"][8] = json!("0x0");
                }
            }
            body = value.to_string();
        }
        let status = u16::try_from(reply["status"].as_u64().unwrap()).unwrap();
        Some((status, body.into_bytes()))
    }

    fn sleep(&mut self, delay_ms: u64) {
        self.slept.push(delay_ms);
    }
}

/// What Stage B's node is asked before anything is signed: the pool fee, then the plan's review.
const REVIEW_READS: [&str; 5] = [
    "starknet_call",
    "starknet_chainId",
    "starknet_getClassHashAt",
    "starknet_getNonce",
    "starknet_estimateFee",
];

/// The pool's fee in the stub: 0.01 STRK.
const POOL_FEE: &str = "0x2386f26fc10000";

fn felts(value: &Value) -> Vec<Felt> {
    let items = value.as_array().unwrap().iter();
    items
        .map(|v| felt::parse(v.as_str().unwrap()).unwrap())
        .collect()
}

/// The hash the node would compute for a written invoke: the core's own hash over the fields the
/// body carries, so the plan's check that the node echoes its hash is exercised.
fn written_hash(tx: &Value) -> Felt {
    let one = |v: &Value| felt::parse(v.as_str().unwrap()).unwrap();
    let hex = |v: &Value| u128::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16);
    let bound = |name: &str| Bound {
        max_amount: hex(&tx["resource_bounds"][name]["max_amount"]).unwrap(),
        max_price_per_unit: hex(&tx["resource_bounds"][name]["max_price_per_unit"]).unwrap(),
    };
    let bounds = Bounds {
        l1_gas: bound("l1_gas"),
        l2_gas: bound("l2_gas"),
        l1_data_gas: bound("l1_data_gas"),
    };
    let (sender, nonce) = (one(&tx["sender_address"]), one(&tx["nonce"]));
    let (calldata, facts) = (felts(&tx["calldata"]), felts(&tx["proof_facts"]));
    sign::invoke_hash_with_proof(
        NetworkId::Mainnet,
        &sender,
        &calldata,
        &nonce,
        &bounds,
        &facts,
    )
    .unwrap()
}

/// Stage B's node: a deployed OpenZeppelin account at nonce 7 on mainnet, the invoke fixture's
/// fee estimate, an accepted write and status. `(method, reply)`.
fn stage_b_node(rpc: &Value) -> Option<(String, String)> {
    let method = rpc["method"].as_str()?;
    let result = match method {
        "starknet_call" => json!([POOL_FEE]),
        "starknet_chainId" => json!("0x534e5f4d41494e"),
        "starknet_getClassHashAt" => json!(OZ_CLASS),
        "starknet_getNonce" => json!("0x7"),
        "starknet_estimateFee" => json!([{
            "l1_data_gas_consumed": "0x2c0", "l1_data_gas_price": "0x5a0",
            "l1_gas_consumed": "0x0", "l1_gas_price": "0x2d5c6b1e1ef",
            "l2_gas_consumed": "0x5f5e100", "l2_gas_price": "0xb2d05e00",
            "overall_fee": "0x4563918244f40000", "unit": "FRI",
        }]),
        "starknet_addInvokeTransaction" => {
            let hash = written_hash(&rpc["params"]["invoke_transaction"]);
            json!({ "transaction_hash": felt::canonical(&hash) })
        }
        "starknet_getTransactionStatus" => {
            json!({ "finality_status": "ACCEPTED_ON_L2", "execution_status": "SUCCEEDED" })
        }
        _ => return None,
    };
    let reply = json!({ "jsonrpc": "2.0", "id": rpc["id"], "result": result });
    Some((method.to_owned(), reply.to_string()))
}

/// The reviewed network fee the stub's estimate yields under Bramble's margin, in FRI.
const REVIEWED_FEE: u128 = 675_000_000_002_280_960;

#[test]
fn stage_b_stops_before_opening_a_send_plan_for_unbound_facts() {
    let job = job("activate-shield");
    let mut env = env_for(&job);
    env.insert(SUBMIT, SUBMIT_TEXT.to_owned());
    env.insert(MAX_FEE, REVIEWED_FEE.to_string());
    let mut stub = Stub::new(&job);
    stub.corrupt_facts = true;
    let smoke = run(&|name| env.get(name).cloned(), &mut stub, stream(&job)).unwrap();
    assert!(!smoke.proved);
    assert_eq!(smoke.submitted, None);
    assert!(stub.stage_b.is_empty());
}

#[test]
fn stage_b_submits_through_the_plan_within_the_fee_cap() {
    let job = job("activate-shield");
    let mut env = env_for(&job);
    env.insert(SUBMIT, SUBMIT_TEXT.to_owned());
    // One unit under the reviewed fee refuses before anything is signed.
    for (max, submits) in [(REVIEWED_FEE - 1, false), (REVIEWED_FEE, true)] {
        env.insert(MAX_FEE, max.to_string());
        let lookup = |name: &str| env.get(name).cloned();
        let mut stub = Stub::new(&job);
        let smoke = run(&lookup, &mut stub, stream(&job)).unwrap();
        let lines = &smoke.lines;
        if !submits {
            assert_eq!(stub.stage_b, REVIEW_READS);
            assert_eq!(smoke.submitted, None);
            assert!(lines
                .iter()
                .any(|l| l.contains("refused") && l.contains(MAX_FEE)));
            continue;
        }
        let mut sent = REVIEW_READS.to_vec();
        sent.extend([
            "starknet_chainId",
            "starknet_getClassHashAt",
            "starknet_getNonce",
            "starknet_estimateFee",
            "starknet_getNonce",
            "starknet_addInvokeTransaction",
            "starknet_getTransactionStatus",
        ]);
        assert_eq!(stub.stage_b, sent);
        let hash = smoke.submitted.clone().unwrap();
        // The approvals (pool fee plus the deposit, both STRK, summed) then `apply_actions`.
        assert!(
            lines
                .iter()
                .any(|l| l == "call: Allow 0x0403…812a to spend 5.01 STRK"),
            "{lines:?}"
        );
        assert!(lines
            .iter()
            .any(|l| l.contains(&hash) && l.contains("accepted")));
        let link = format!("https://starkscan.co/tx/{hash}");
        assert!(
            lines
                .iter()
                .any(|l| l.contains("Accepted") && l.contains(&link)),
            "{lines:?}"
        );
        assert_no_secret(lines, job["inputs"]["viewingKey"].as_str().unwrap());
    }
}

#[test]
fn stage_b_needs_the_exact_flag_and_a_cap() {
    let base = env_for(&job("register"));
    for (flag, cap, expected) in [
        ("yes", Some("1"), Refusal::Invalid(SUBMIT)),
        (SUBMIT_TEXT, None, Refusal::Missing(MAX_FEE)),
        (SUBMIT_TEXT, Some("0.5"), Refusal::Invalid(MAX_FEE)),
    ] {
        let mut env = base.clone();
        env.insert(SUBMIT, flag.to_owned());
        if let Some(cap) = cap {
            env.insert(MAX_FEE, cap.to_owned());
        }
        let lookup = |name: &str| env.get(name).cloned();
        let mut stub = Stub::empty();
        assert_eq!(
            run(&lookup, &mut stub, stream(&job("register"))).err(),
            Some(expected)
        );
        assert!(stub.calls.is_empty());
    }
}

/// Lowercase hex digits of a felt, no `0x`, no leading zeros.
fn digits(value: &str) -> String {
    felt::canonical(&felt::parse(value).unwrap())
        .trim_start_matches("0x")
        .to_owned()
}

/// Fails if any line holds the viewing key (which is also the `compile_actions` key slot), the
/// account key, or a word of the phrase.
fn assert_no_secret(lines: &[String], viewing_key: &str) {
    let account_key = account_key(PHRASE, None, Ladder::Account, 0).unwrap();
    let keys = [
        digits(viewing_key),
        digits(&felt::canonical(account_key.expose_secret())),
    ];
    let words: Vec<&str> = PHRASE.split(' ').collect();
    for line in lines {
        let lower = line.to_lowercase();
        for key in &keys {
            assert!(!lower.contains(key.as_str()), "a key in: {line}");
        }
        for word in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
            assert!(!words.contains(&word), "a phrase word in: {line}");
        }
    }
}

#[test]
fn register_and_activate_shield_prove_through_the_harness() {
    for id in ["register", "activate-shield"] {
        let job = job(id);
        let env = env_for(&job);
        let lookup = |name: &str| env.get(name).cloned();
        let mut stub = Stub::new(&job);
        let smoke = run(&lookup, &mut stub, stream(&job)).unwrap_or_else(|r| panic!("{id}: {r}"));
        assert!(smoke.proved, "{id}: {:?}", smoke.lines);
        assert_eq!(stub.unused(), 0, "{id}: every recorded request is made");
        assert!(stub.slept.is_empty(), "{id}");
        // The block read, then the job's requests; each to the configured hosts only. Then
        // Stage B's pool fee and the plan's review, and nothing signed.
        assert_eq!(
            stub.calls.len(),
            job["requests"].as_array().unwrap().len() + 1 + 5
        );
        assert_eq!(stub.stage_b, REVIEW_READS, "{id}");
        assert!(smoke.lines.iter().any(|line| line.contains(STAGE_B)));
        assert!(smoke
            .lines
            .iter()
            .any(|line| line.starts_with("review only")));
        assert_eq!(smoke.submitted, None);
        assert!(smoke
            .lines
            .iter()
            .any(|line| line == "CallSet digests signed: 1"));
        assert_no_secret(&smoke.lines, job["inputs"]["viewingKey"].as_str().unwrap());
    }
}

#[test]
fn every_refusal_comes_before_any_request() {
    let base = env_for(&job("register"));
    let without = |name: &str| {
        let mut env = base.clone();
        env.remove(name);
        env
    };
    let with = |name: &'static str, value: &str| {
        let mut env = base.clone();
        env.insert(name, value.to_owned());
        env
    };
    let cases = [
        (without(POOL), Refusal::Missing(POOL)),
        (without(MNEMONIC), Refusal::Missing(MNEMONIC)),
        (without(JOB), Refusal::Missing(JOB)),
        (
            with(DISCOVERY_URL, "http://d.example/discovery"),
            Refusal::Invalid(DISCOVERY_URL),
        ),
        (
            with(PROVER_URL, "https://p.example/prove?key=1"),
            Refusal::Invalid(PROVER_URL),
        ),
        (
            with(RPC_URL, "http://localhost:5050"),
            Refusal::Invalid(RPC_URL),
        ),
        (without(MAINNET_ACK), Refusal::MainnetNotAcknowledged),
        (with(MAINNET_ACK, "yes"), Refusal::MainnetNotAcknowledged),
        (with(ACCOUNT_INDEX, "1"), Refusal::AddressMismatch),
        (with(JOB, "deposit"), Refusal::Missing(AMOUNT)),
        (without(SEND_VIEWING_KEY), Refusal::NotConfirmed),
        (with(SEND_VIEWING_KEY, "yes"), Refusal::NotConfirmed),
    ];
    for (env, expected) in cases {
        let lookup = |name: &str| env.get(name).cloned();
        let mut stub = Stub::empty();
        let refused = run(&lookup, &mut stub, stream(&job("register")));
        assert_eq!(refused.err(), Some(expected));
        assert!(stub.calls.is_empty(), "{expected:?}: nothing sent");
    }
    // Sepolia needs no acknowledgement; a refusal never echoes a value.
    let sepolia = {
        let mut env = without(MAINNET_ACK);
        env.insert(NETWORK, "SN_SEPOLIA".to_owned());
        env
    };
    assert!(config(&|name: &str| sepolia.get(name).cloned()).is_ok());
    let wrong_phrase = with(MNEMONIC, "abandon abandon zebra");
    let refused = config(&|name: &str| wrong_phrase.get(name).cloned()).err();
    assert_eq!(refused, Some(Refusal::Invalid(MNEMONIC)));
    assert!(!refused.unwrap().to_string().contains("zebra"));
}

#[test]
fn curl_takes_the_body_on_stdin_only() {
    let url = "https://p.example/prove";
    let curl = live::curl_post(url, 4096, 30_000);
    let args: Vec<&str> = curl.get_args().map(|arg| arg.to_str().unwrap()).collect();
    assert_eq!(curl.get_program(), "curl");
    assert_eq!(
        args,
        [
            "-sS",
            "--proto",
            "=https",
            "--max-redirs",
            "0",
            "--max-time",
            "30.000",
            "--max-filesize",
            "4096",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            "-w",
            "\n%{http_code}",
            url,
        ]
    );
    let args = live::curl_post(url, 1, 1_500);
    assert!(args.get_args().any(|arg| arg == "1.500"));
}
