//! The Shadow accounts sweep end to end (`prepare_strk20_shadow_sweep`), replaying every
//! `kind: "sweep"` line of `fixtures/extension-strk20-shadow-ops.jsonl` through a wallet on the
//! parity phrase: the line's scopes are written to the vault, its tracked tokens are the
//! preferences, the node answers the recorded replies (the anonymizer is scripted, so it lists the
//! same shadow addresses for this account's partial commitment), and the private balance holds
//! the line's `privateBalance` of STRK. Compared with the extension: the refusal, every request
//! but the partial commitment, the review's facts, the scopes after the review, the batch bound to
//! the origin's scope in the proof request, the execute result and the activity row (account id
//! and time normalised). The quote, pool fee and proof are this suite's scripted service; the
//! byte-exact read and batch are `privacy/shadow_sweep_tests.rs`.
#![cfg(feature = "testing")]

use std::sync::Arc;

use bramble_core::testing::{open_vault, seal_container_vault};
use bramble_core::{
    NetworkId, PrivacyPurpose, PrivacyReply, PrivacyStep, RpcResponse, Strk20ProofPurpose,
    Strk20ProofStep, Strk20ShadowSweep, Strk20ShadowSweepStep as Step, TokenPreferences,
    WalletCore, PORTFOLIO_POLICY,
};
use serde_json::{json, Value};
use starknet_wallet_core::accounts::Ladder;
use starknet_wallet_core::privacy::hashes::compute_note_id;
use starknet_wallet_core::privacy::shadow_reads::scope_commitment;
use starknet_wallet_core::send::maturity_store::MATURITY_FILE;
use starknet_wallet_core::{compute_channel_key, encode_short_string, felt, Felt, SecretFelt};

use crate::strk20_support::bind_scripted_reply;
use crate::wallet_privacy_support::{account_id, wallet, MAINNET_CHAIN, PASSWORD, PHRASE};

const STRK: &str = "0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
const SUBMITTED_AT: u64 = 1_700_000_000_000;

fn lines() -> Vec<Value> {
    include_str!("fixtures/extension-strk20-shadow-ops.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn canonical(value: &mut Value) {
    match value {
        Value::String(s) if s.starts_with("0x") => {
            if let Some(f) = felt::parse(s) {
                *s = felt::canonical(&f);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(canonical),
        Value::Object(map) => map.values_mut().for_each(canonical),
        _ => {}
    }
}

fn rpc(id: u64, result: Value) -> PrivacyReply {
    PrivacyReply::Rpc {
        id,
        body: json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string(),
        now_ms: 0,
    }
}

fn http(id: u64, body: Value) -> PrivacyReply {
    PrivacyReply::Http {
        id,
        status: 200,
        body: body.to_string().into_bytes(),
        now_ms: 0,
    }
}

#[path = "strk20_shadow_sweep_parity/run.rs"]
mod run;
use run::{quote, Run};

#[derive(Clone, Copy, PartialEq)]
enum During {
    Nothing,
    /// A second confirm, which must leave the write's outcome unknown.
    Stray,
    Lock,
    /// A lock, then no answer from the relay.
    LockAndLose,
}

/// The answer the handler gives for a step, in the extension's shape where it has one.
/// `during`: what happens once the relay write is out, before its answer.
fn replay(header: &Value, case: &Value, during: During) -> usize {
    let id = text(&case["id"]);
    let run = Run::new(case);
    let message = &case["message"];
    let expected = &case["response"];
    let private =
        u128::from_str_radix(text(&case["privateBalance"]).trim_start_matches("0x"), 16).unwrap();
    let preferences = Run::preferences(case);
    let tracked = preferences.tracked(NetworkId::Mainnet);
    if tracked.len() != case["tokens"].as_array().unwrap().len() {
        // Mobile's preferences keep one token per address, so two tracked tokens sharing one
        // cannot reach the sweep through a wallet; `shadow_sweep_tests` replays the refusal.
        assert_eq!(id, "two-tracked-tokens-share-an-address");
        return 0;
    }
    let opened = run.core.clone().prepare_strk20_shadow_sweep(
        run.account.clone(),
        text(&message["origin"]).into(),
        text(&message["label"]).into(),
        text(&message["nonce"]).into(),
        preferences,
    );
    let sweep: Arc<Strk20ShadowSweep> = match opened {
        Ok(sweep) => sweep,
        Err(bramble_core::CoreError::InvalidInput { reason }) => {
            assert_eq!(expected, &json!({ "error": reason }), "{id}");
            assert!(case["rpc"].as_array().unwrap().is_empty(), "{id}");
            return 0;
        }
        Err(other) => panic!("{id}: {other:?}"),
    };
    let exchanges = case["rpc"].as_array().unwrap();
    let mut at = 0;
    let mut fee_recipient = String::new();
    let mut step = sweep.start().unwrap();
    let outcome = loop {
        step = match step {
            Step::ShadowRead { requests, delay_ms } => {
                assert_eq!(delay_ms, 0, "{id}");
                let mut replies = Vec::new();
                for (request, exchange) in requests.iter().zip(&exchanges[at..]) {
                    let mut ours: Value = serde_json::from_str(&request.body).unwrap();
                    let mut theirs: Value = serde_json::from_str(text(&exchange["body"])).unwrap();
                    // The partial commitment is this account's, not the fixture's.
                    if theirs["params"]["request"]["calldata"]
                        .as_array()
                        .unwrap()
                        .len()
                        == 4
                    {
                        theirs["params"]["request"]["calldata"][0] =
                            ours["params"]["request"]["calldata"][0].clone();
                    }
                    canonical(&mut ours);
                    canonical(&mut theirs);
                    assert_eq!(ours, theirs, "{id}: request {at}");
                    replies.push(RpcResponse {
                        id: request.id,
                        body: text(&exchange["reply"]).into(),
                    });
                }
                at += requests.len();
                sweep.answer_shadow_read(replies).unwrap()
            }
            Step::BalanceRead {
                step: PrivacyStep::Rpc {
                    id: rid, purpose, ..
                },
                ..
            } => {
                let result = match purpose {
                    PrivacyPurpose::ChainId => json!(MAINNET_CHAIN),
                    PrivacyPurpose::PoolKey => json!([run.own_key]),
                    PrivacyPurpose::PoolFee => json!(["0x2a"]),
                    other => panic!("{id}: balance RPC {other:?}"),
                };
                sweep.advance(rpc(rid, result)).unwrap()
            }
            Step::BalanceRead {
                step: PrivacyStep::Post {
                    id: rid, purpose, ..
                },
                ..
            } => {
                let body = match purpose {
                    PrivacyPurpose::PreflightCheck => {
                        json!({"block_ref": 7000, "sender_registered": true})
                    }
                    PrivacyPurpose::IncomingState => run.notes(private),
                    other => panic!("{id}: balance POST {other:?}"),
                };
                sweep.advance(http(rid, body)).unwrap()
            }
            Step::Prepare {
                step:
                    Strk20ProofStep::Rpc {
                        id: rid, purpose, ..
                    },
            } => {
                let result = match purpose {
                    Strk20ProofPurpose::ChainId => json!(MAINNET_CHAIN),
                    Strk20ProofPurpose::Maturity | Strk20ProofPurpose::BlockNumber => json!(7010),
                    Strk20ProofPurpose::Readiness => json!("0x123"),
                    Strk20ProofPurpose::Registration => json!([run.own_key]),
                    Strk20ProofPurpose::PoolFee => json!(["0x2a"]),
                    Strk20ProofPurpose::PoolNonce => json!("0x2a"),
                    Strk20ProofPurpose::ProofValidity => json!(["0x100"]),
                    _ => panic!("{id}: unexpected proof RPC"),
                };
                sweep.advance(rpc(rid, result)).unwrap()
            }
            Step::Prepare {
                step:
                    Strk20ProofStep::Post {
                        id: rid,
                        purpose,
                        body,
                        ..
                    },
            } => {
                let reply = match purpose {
                    Strk20ProofPurpose::OutgoingState => run.outgoing(),
                    Strk20ProofPurpose::IncomingState => run.notes(private),
                    Strk20ProofPurpose::Prove => run.proof(header, case, &fee_recipient, &body),
                    _ => panic!("{id}: unexpected proof POST"),
                };
                sweep.advance(http(rid, reply)).unwrap()
            }
            Step::RelayQuote { request } => {
                sweep.advance(http(request.id, quote(request.id))).unwrap()
            }
            Step::Review { review } => {
                let facts = &expected["strk20Preparation"]["summaryTexts"];
                assert_eq!(
                    facts[0]["facts"],
                    json!({"nonce": review.nonce, "origin": review.origin}),
                    "{id}"
                );
                assert_eq!(
                    facts[1]["facts"]["address"],
                    json!(review.anonymizer),
                    "{id}"
                );
                assert_eq!(
                    facts[2]["facts"]["tokens"],
                    json!(review.tokens.join(", ")),
                    "{id}"
                );
                assert_eq!(
                    (review.fee.token.as_str(), review.fee.amount.as_str()),
                    (STRK, "42"),
                    "{id}"
                );
                assert_eq!(review.account_id, run.account);
                fee_recipient = review.fee.recipient.clone();
                // The scope records the swept nonce before the review is shown.
                let scopes = run.core.strk20_shadow_scopes(run.account.clone()).unwrap();
                let after: Vec<(String, String, Vec<String>)> = case["scopesAfterReview"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| {
                        (
                            text(&s["origin"]).into(),
                            text(&s["anonymizer"]).into(),
                            serde_json::from_value(s["nonces"].clone()).unwrap(),
                        )
                    })
                    .collect();
                let ours: Vec<_> = scopes
                    .into_iter()
                    .map(|s| (s.origin, s.anonymizer, s.nonces))
                    .collect();
                assert_eq!(ours, after, "{id}: scopes after review");
                sweep.confirm(SUBMITTED_AT).unwrap()
            }
            Step::RelayExecute { .. } if during == During::Stray => {
                let unknown = matches!(sweep.confirm(SUBMITTED_AT).unwrap(), Step::OutcomeUnknown);
                assert!(unknown && !sweep.cancel(), "{id}");
                return usize::MAX;
            }
            Step::RelayExecute { request } => {
                if matches!(during, During::Lock | During::LockAndLose) {
                    run.core.lock();
                }
                if during == During::LockAndLose {
                    let lost = PrivacyReply::TransportFailure {
                        id: request.id,
                        now_ms: 0,
                    };
                    let step = sweep.advance(lost).unwrap();
                    assert!(
                        matches!(step, Step::OutcomeUnknown) && !sweep.cancel(),
                        "{id}"
                    );
                    run.core.unlock(PASSWORD.into()).unwrap();
                    assert!(run.core.activity(run.account.clone()).unwrap().is_empty());
                    return usize::MAX;
                }
                let reply = json!({"jsonrpc": "2.0", "id": request.id,
                    "result": {"transaction_hash": text(&case["executed"]["transactionHash"])}});
                sweep.advance(http(request.id, reply)).unwrap()
            }
            Step::Submitted { transaction_hash } => {
                break json!({"ok": true, "transactionHash": transaction_hash});
            }
            Step::Failed { error } => break json!({ "error": error }),
            Step::OutcomeUnknown => panic!("{id}: outcome unknown"),
            _ => panic!("{id}: unexpected step"),
        };
    };
    assert_eq!(at, exchanges.len(), "{id}: every recorded request was sent");
    if during == During::Lock {
        run.core.unlock(PASSWORD.into()).unwrap();
        let journal = std::fs::read_to_string(run._dir.path().join(MATURITY_FILE)).unwrap();
        assert!(
            journal.contains(text(&case["executed"]["transactionHash"])),
            "{id}: the hash is journaled"
        );
    }
    if case["executed"].is_null() {
        assert_eq!(&outcome, expected, "{id}");
        let scopes = run.core.strk20_shadow_scopes(run.account.clone()).unwrap();
        let recorded: Vec<Vec<String>> = case["scopesAfterReview"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| serde_json::from_value(s["nonces"].clone()).unwrap())
            .collect();
        let ours: Vec<_> = scopes.into_iter().map(|s| s.nonces).collect();
        assert_eq!(ours, recorded, "{id}: a refusal records nothing");
    } else {
        assert_eq!(outcome, case["executed"], "{id}");
    }
    let rows = run.core.activity(run.account.clone()).unwrap();
    let ours: Vec<Value> = rows.iter().map(row_json).collect();
    assert_eq!(Value::Array(ours), case["activity"], "{id}: activity");
    at
}

/// The row as the extension writes it, its account id the fixture's. Only the fields a relayed
/// write records may be set: no amount, token, counterparty or fee.
fn row_json(row: &bramble_core::ActivityEntry) -> Value {
    assert!(row.amount.is_none() && row.token.is_none() && row.token_address.is_none());
    assert!(row.counterparty.is_none() && row.direction.is_none() && row.fee_payer.is_none());
    assert!(row.fee_paid.is_none() && row.user_fee.is_none() && row.relay.is_none());
    assert_eq!(row.kind, bramble_core::ActivityKind::Invoke);
    assert_eq!(row.network, NetworkId::Mainnet);
    assert_eq!(row.origin, Some(bramble_core::ActivityOrigin::Wallet));
    assert_eq!(row.status, bramble_core::TxStatus::Pending);
    json!({"accountId": "SN_MAIN:0xabcabcdef", "hash": row.hash, "kind": "invoke",
        "networkId": "SN_MAIN", "summary": row.summary, "origin": "wallet", "status": "pending",
        "submittedAt": row.submitted_at})
}

#[test]
fn every_recorded_sweep_runs_through_the_wallet_as_the_extension() {
    let lines = lines();
    let header = &lines[0];
    let sweeps: Vec<&Value> = lines.iter().filter(|l| l["kind"] == "sweep").collect();
    assert_eq!(sweeps.len(), 8);
    let exchanged: usize = sweeps
        .iter()
        .map(|case| replay(header, case, During::Nothing))
        .sum();
    // The twin-token line's 4 exchanges are `shadow_sweep_tests`' alone.
    assert_eq!(exchanged, 12);
}

#[test]
fn a_second_confirm_after_the_relay_write_leaves_its_outcome_unknown() {
    let lines = lines();
    let case = lines.iter().find(|l| !l["executed"].is_null()).unwrap();
    assert_eq!(replay(&lines[0], case, During::Stray), usize::MAX);
}

// The write was handed off, so its answer still names the row and the journal's hash.
#[test]
fn a_sweep_locked_while_its_write_is_out_still_records_the_answer() {
    let lines = lines();
    let case = lines.iter().find(|l| !l["executed"].is_null()).unwrap();
    let sent = case["rpc"].as_array().unwrap().len();
    assert_eq!(replay(&lines[0], case, During::Lock), sent);
    assert_eq!(replay(&lines[0], case, During::LockAndLose), usize::MAX);
}
