//! A proof's preparation (`privacy::prepare::ProofPreparation`) against the extension's
//! `prepareWith` (`fixtures/extension-strk20-prepare.jsonl`). Each line's `events` are what the
//! extension did, in order, and the preparation must do the same:
//!
//! - every chain read (the maturity wait's tip, the readiness reads at the candidate block) is the
//!   recorded request's body as JSON, apart from its JSON-RPC id (the extension's restart with
//!   each round's provider), and gets the recorded reply;
//! - a maturity poll pause is Bramble's poll pause; a round pause is the recorded delay;
//! - `beforeProof` is the preparation's `Gate`, where it falls;
//! - a build (`createProofInvocation`) is the job's discovery, at the recorded block, answered as
//!   the recorded outcome says (an indexer 429 or 500, or a page and the pool nonce); a prove is
//!   the job's prove request, answered likewise;
//! - the outcome is the recorded one: the proving block, a simulation's blank proof, or the
//!   refusal the extension's error names.
//!
//! What the job does inside a build or a prove is `strk20_job_parity`'s; here it only has to reach
//! the same seams. The job proves a registration (with the line's deposits) under a test key.

use std::collections::VecDeque;
use std::sync::Arc;

use bramble_core::catalogs::networks;
use bramble_core::strk20::STRK20_MATURITY;
use serde_json::{json, Value};
use starknet_wallet_core::host::Clock;
use starknet_wallet_core::privacy::config::Route;
use starknet_wallet_core::privacy::entropy::Entropy;
use starknet_wallet_core::privacy::job::{ProofHost, ProofInputs, ProofPurpose, ProofStep};
use starknet_wallet_core::privacy::plan::PrivacyHost;
use starknet_wallet_core::privacy::prepare::{
    Phase, PrepareHost, PrepareInputs, PrepareRefusal, PrepareStep, ProofPreparation,
};
use starknet_wallet_core::privacy::proof::{
    ProofLimits, ProofRefusal, ProofSigner, ReviewedAction,
};
use starknet_wallet_core::privacy::readiness::HistoricalState;
use starknet_wallet_core::privacy::types::{PrivacyFailure, PrivacyReply};
use starknet_wallet_core::send::maturity::{LiveSends, MaturityHost};
use starknet_wallet_core::send::types::SignRefusal;
use starknet_wallet_core::{
    felt, sign_stark_hash, Error, Felt, NetworkId, SecretFelt, StarkSignature,
};

use crate::plan_support::MemoryStorage;
use crate::strk20_job_parity::BRAMBLE_RETRY;

const FIXTURE: &str = include_str!("fixtures/extension-strk20-prepare.jsonl");
const NOW: u64 = 1_800_000_000_000;
/// A test signer for the job's `CallSet`; nothing it signs is recorded.
const SIGNER: u64 = 0x1234_5678_90ab_cdef;
const VIEWING_KEY: u64 = 0x5eed;

struct Zeros;

impl Entropy for Zeros {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        bytes.fill(0);
        Ok(())
    }
}

struct Fixed;

impl Clock for Fixed {
    fn monotonic_ms(&self) -> u64 {
        NOW
    }
    fn boot_id(&self) -> String {
        "boot".into()
    }
}

struct Host {
    storage: MemoryStorage,
    live: Arc<LiveSends>,
    clock: Fixed,
}

impl PrivacyHost for Host {
    fn viewing_key(&self, _chain_id: &str, _pool_address: &str) -> Option<SecretFelt> {
        Some(SecretFelt::new(Felt::from(VIEWING_KEY)))
    }
}

impl ProofHost for Host {
    fn sign(&self, hash: &Felt) -> Result<StarkSignature, SignRefusal> {
        let key = SecretFelt::new(Felt::from(SIGNER));
        sign_stark_hash(&key, &felt::canonical(hash)).map_err(|_| SignRefusal::Failed)
    }
}

impl PrepareHost for Host {
    fn maturity(&self) -> Option<MaturityHost<'_>> {
        Some(MaturityHost {
            storage: &self.storage,
            live: &self.live,
            clock: &self.clock,
        })
    }
}

fn hex(value: &Value) -> Felt {
    felt::parse(value.as_str().unwrap()).unwrap()
}

fn public_key() -> Felt {
    let key = SecretFelt::new(Felt::from(SIGNER));
    hex(&json!(sign_stark_hash(&key, "0x1").unwrap().public_key))
}

fn inputs(line: &Value) -> PrepareInputs {
    let deposits = line["actions"].as_array().unwrap().iter().map(|action| {
        assert_eq!(action["type"], "deposit");
        ReviewedAction::Deposit {
            token: hex(&action["token"]),
            amount: Felt::from_dec_str(action["amount"].as_str().unwrap()).unwrap(),
            recipient: None,
        }
    });
    let historical = match line["historicalState"].as_str() {
        None => None,
        Some("registration") => Some(HistoricalState::Registration),
        Some("deposits") => Some(HistoricalState::Deposits),
        Some("first-shield") => Some(HistoricalState::FirstShield),
        Some(other) => panic!("{other}"),
    };
    assert_eq!(
        line["provingBlockDepth"].as_u64(),
        Some(STRK20_MATURITY.depth)
    );
    PrepareInputs {
        job: ProofInputs {
            account: hex(&line["account"]),
            signer: ProofSigner::Key(public_key()),
            actions: std::iter::once(ReviewedAction::Register)
                .chain(deposits)
                .collect(),
            proving_block: 0,
            route: Route {
                network: NetworkId::Mainnet,
                ohttp: false,
                discovery_url: "https://d.example/discovery".into(),
                pool_address: line["pool"].as_str().unwrap().into(),
                pool: hex(&line["pool"]),
            },
            prover_url: "https://p.example/prover".into(),
            anonymizer: None,
            limits: ProofLimits::CEILING,
            max_notes: 64,
            retry: BRAMBLE_RETRY,
        },
        maturity: STRK20_MATURITY,
        proof_request_ms: 120_000,
        proving_ms: 180_000,
        rounds: 3,
        historical,
        simulate: line["simulate"].as_bool().unwrap(),
    }
}

/// A JSON-RPC body or reply with its id taken out.
fn without_id(mut value: Value) -> Value {
    value.as_object_mut().unwrap().remove("id");
    value
}

fn http(id: u64, status: u16, body: &str) -> PrivacyReply {
    PrivacyReply::Http {
        id,
        status,
        body: body.as_bytes().to_vec(),
        now_ms: NOW,
    }
}

/// The recorded outcome of a build or prove as the job's service would answer it.
fn failed_reply(id: u64, outcome: &str) -> PrivacyReply {
    match outcome {
        "rate-limited" => http(id, 429, "Too Many Requests"),
        "failed" => http(id, 500, "oops"),
        other => panic!("{other}"),
    }
}

/// The refusal the extension's error message names.
fn refusal_for(message: &str) -> PrepareRefusal {
    if message.contains("(proving/rate-limited)") {
        return PrepareRefusal::Proof(ProofRefusal::Throttled);
    }
    if message.contains("Indexer API") && message.contains("(500)") {
        return PrepareRefusal::Proof(ProofRefusal::Discovery(PrivacyFailure::ServiceUnavailable));
    }
    panic!("unmapped: {message}");
}

fn replay(line: &Value) {
    let name = line["id"].as_str().unwrap();
    let host = Host {
        storage: MemoryStorage::default(),
        live: Arc::default(),
        clock: Fixed,
    };
    let network = networks::info(NetworkId::Mainnet);
    assert_eq!(network.chain_id, line["chainId"].as_str().unwrap());
    let pool = line["pool"].as_str().unwrap();
    let mut prep = ProofPreparation::with_entropy(network, inputs(line), None, Zeros).unwrap();
    let mut events: VecDeque<Value> = line["events"].as_array().unwrap().clone().into();
    let mut next = |what: &str| {
        let event = events
            .pop_front()
            .unwrap_or_else(|| panic!("{name}: no event left for {what}"));
        assert!(
            event.get(what).is_some(),
            "{name}: wanted {what}, got {event}"
        );
        event
    };
    let mut block = None;
    let mut step = prep
        .advance(&host, PrivacyReply::Start { now_ms: NOW })
        .unwrap();
    let ended = loop {
        step = match step {
            PrepareStep::Request(ProofStep::Rpc {
                id,
                body,
                purpose: ProofPurpose::Maturity | ProofPurpose::Readiness,
            }) => {
                let event = next("request");
                let sent: Value = serde_json::from_str(&body).unwrap();
                assert_eq!(
                    without_id(sent),
                    without_id(event["request"].clone()),
                    "{name}"
                );
                let mut reply = without_id(event["reply"].clone());
                if let Some(tip) = reply.get("result").and_then(Value::as_u64) {
                    block = Some(tip - STRK20_MATURITY.depth);
                }
                reply["id"] = json!(id);
                let reply = PrivacyReply::Rpc {
                    id,
                    body: reply.to_string(),
                    now_ms: NOW,
                };
                prep.advance(&host, reply).unwrap()
            }
            PrepareStep::Request(ProofStep::Wait { delay_ms }) => {
                let event = next("pause");
                if event["pause"] == "maturity" {
                    assert_eq!(
                        prep.progress().unwrap().phase,
                        Phase::WaitingForPoolMaturity
                    );
                    assert_eq!(delay_ms, u64::from(STRK20_MATURITY.poll_pause_ms), "{name}");
                } else {
                    assert_eq!(Some(delay_ms), event["delayMs"].as_u64(), "{name}");
                    let attempt = event["attempt"].as_u64().unwrap();
                    assert_eq!(u64::from(prep.progress().unwrap().attempt), attempt + 1);
                }
                prep.advance(&host, PrivacyReply::WaitElapsed { now_ms: NOW })
                    .unwrap()
            }
            PrepareStep::Gate => {
                next("gate");
                prep.gate_passed(&host).unwrap()
            }
            PrepareStep::Request(ProofStep::Post {
                id,
                purpose: ProofPurpose::OutgoingState,
                ..
            }) => {
                let event = next("build");
                assert_eq!(event["build"].as_u64(), block, "{name}");
                match event["outcome"].as_str().unwrap() {
                    "ok" => {
                        let block = block.unwrap();
                        let page = format!(
                            r#"{{"block_ref":{block},"channels":[],"cursor":{{"channel_discovery_complete":true,"total_n_channels":0}},"subchannels":[]}}"#
                        );
                        let nonce = prep.advance(&host, http(id, 200, &page)).unwrap();
                        let PrepareStep::Request(ProofStep::Rpc { id, .. }) = nonce else {
                            panic!("{name}: {nonce:?}");
                        };
                        let reply = format!(r#"{{"jsonrpc":"2.0","id":{id},"result":"0x2a"}}"#);
                        prep.advance(
                            &host,
                            PrivacyReply::Rpc {
                                id,
                                body: reply,
                                now_ms: NOW,
                            },
                        )
                        .unwrap()
                    }
                    outcome => prep.advance(&host, failed_reply(id, outcome)).unwrap(),
                }
            }
            PrepareStep::Request(ProofStep::Post {
                id,
                purpose: ProofPurpose::Prove,
                ..
            }) => {
                let event = next("prove");
                assert_eq!(event["prove"].as_u64(), block, "{name}");
                match event["outcome"].as_str().unwrap() {
                    "ok" => {
                        let mut proved = json!({
                            "jsonrpc": "2.0", "id": NOW,
                            "result": {
                                "l2_to_l1_messages": [{"from_address": pool, "payload": ["0x5ca1ab1e", "0x0"], "to_address": "0x0"}],
                                "proof": "cHJvb2Y="
                            }
                        });
                        crate::strk20_support::bind_scripted_reply(&mut proved, block.unwrap());
                        prep.advance(&host, http(id, 200, &proved.to_string()))
                            .unwrap()
                    }
                    outcome => prep.advance(&host, failed_reply(id, outcome)).unwrap(),
                }
            }
            other => break other,
        };
    };
    assert!(events.is_empty(), "{name}: left over {events:?}");
    let outcome = &line["outcome"];
    match ended {
        PrepareStep::Proved(prepared) => {
            assert_eq!(
                Some(prepared.proving_block),
                outcome["provingBlock"].as_u64()
            );
            assert!(
                !outcome["proof"]["data"].as_str().unwrap().is_empty(),
                "{name}"
            );
        }
        PrepareStep::Simulated { call } => {
            assert_eq!(call.contract_address, hex(&json!(pool)));
            assert_eq!(
                outcome["proof"]["data"], "",
                "{name}: the extension blanks it"
            );
        }
        PrepareStep::Failed { refusal } => {
            let message = outcome["error"]["message"].as_str().unwrap();
            assert_eq!(refusal, refusal_for(message), "{name}");
        }
        other => panic!("{name}: {other:?}"),
    }
}

#[test]
fn the_preparation_does_what_the_extensions_prepare_with_did() {
    let lines: Vec<Value> = FIXTURE
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 6);
    for line in &lines {
        assert_eq!(line["kind"], "prepare");
        replay(line);
    }
}
