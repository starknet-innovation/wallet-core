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

/// The parity wallet with the line's scopes recorded for its Mainnet account.
struct Run {
    _dir: tempfile::TempDir,
    core: Arc<WalletCore>,
    account: String,
    address: String,
    own_key: String,
    pool: String,
}

impl Run {
    fn new(case: &Value) -> Self {
        let (dir, core) = wallet();
        let account = account_id(&core, NetworkId::Mainnet);
        let path = dir.path().to_string_lossy().to_string();
        core.lock();
        let mut payload: Value =
            serde_json::from_str(&open_vault(&path, PASSWORD).unwrap()).unwrap();
        let mut scopes = case["scopes"].clone();
        for scope in scopes.as_array_mut().unwrap() {
            scope["accountId"] = json!(account);
        }
        payload["shadowAccountScopes"] = scopes;
        seal_container_vault(&path, PASSWORD, 14, &payload.to_string()).unwrap();
        core.unlock(PASSWORD.into()).unwrap();
        let (own_key, pool) = bramble_core::testing::strk20_viewing_public_key(
            PHRASE,
            Ladder::Account,
            0,
            NetworkId::Mainnet,
        )
        .unwrap();
        let address = account.split_once(':').unwrap().1.to_owned();
        Self {
            _dir: dir,
            core,
            account,
            address,
            own_key,
            pool,
        }
    }

    fn preferences(case: &Value) -> Arc<TokenPreferences> {
        let tokens: Vec<Value> = case["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                json!({"address": t["address"], "decimals": t["decimals"], "id": t["id"],
                    "name": t["symbol"], "networkId": "SN_MAIN", "symbol": t["symbol"]})
            })
            .collect();
        TokenPreferences::new(Some(
            json!({"schema": PORTFOLIO_POLICY.schema, "displayCurrency": "usd",
                "explorerFallback": {}, "hiddenTokens": [], "tokens": tokens})
            .to_string(),
        ))
    }

    fn key(&self) -> SecretFelt {
        let key = bramble_core::testing::strk20_viewing_key(PHRASE, 0, MAINNET_CHAIN, &self.pool)
            .unwrap();
        SecretFelt::new(felt::parse(&key).unwrap())
    }

    /// The private balance: one STRK note of `amount` (none when zero).
    fn notes(&self, amount: u128) -> Value {
        let id = compute_note_id(
            &SecretFelt::new(Felt::from(0x77u64)),
            &felt::parse(STRK).unwrap(),
            0,
        );
        let notes = if amount == 0 {
            json!([])
        } else {
            json!([{"amount": amount.to_string(), "block_number": 7000, "index": 0,
                "note_id": felt::canonical(&id), "salt": "101", "sender_addr": "0x123",
                "token": STRK}])
        };
        json!({"block_ref": 7000, "channels": [{"sender_addr": "0x123", "channel_key": "0x77"}],
            "notes": notes, "subchannels": [], "cursor": {"channel_discovery_complete": true}})
    }

    fn outgoing(&self) -> Value {
        let own = felt::parse(&self.address).unwrap();
        let channel = compute_channel_key(
            &own,
            &self.key(),
            &own,
            &felt::parse(&self.own_key).unwrap(),
        );
        json!({"block_ref": 7000, "channels": [{"recipient_addr": self.address,
            "recipient_public_key": self.own_key, "channel_key": channel.expose_secret_hex().as_str()}],
            "subchannels": [], "cursor": {"channel_discovery_complete": true, "total_n_channels": 1}})
    }

    /// The prover's answer, bound to the sweep's batch: the fee withdrawal, then the anonymizer's
    /// invoke with the commitment of this account's scope and the batch's own invoke data.
    fn proof(&self, header: &Value, case: &Value, fee_recipient: &str, body: &[u8]) -> Value {
        let request: Value = serde_json::from_slice(body).unwrap();
        let calldata = request["params"]["transaction"]["calldata"]
            .as_array()
            .unwrap();
        let name = encode_short_string(text(&header["dappName"])).unwrap();
        let nonce = felt::parse(text(&case["message"]["nonce"])).unwrap();
        // `ComputeAndInvoke`: the scope's name and nonce, then the invoke data.
        let compute = [
            json!("0x2"),
            json!(felt::canonical(&name)),
            json!(felt::canonical(&nonce)),
        ];
        let at = calldata
            .windows(3)
            .position(|items| items == compute)
            .expect("the shadow invoke under the origin's scope");
        // Every swept token is an open note to this account under its own key.
        for transfer in &case["submitted"][0].as_array().unwrap()[..] {
            if transfer["type"] == "transfer" {
                let token = felt::canonical(&felt::parse(text(&transfer["token"])).unwrap());
                let note = [json!(self.address), json!(self.own_key), json!(token)];
                assert!(calldata.windows(3).any(|items| items == note), "{token}");
            }
        }
        let length =
            usize::from_str_radix(text(&calldata[at + 3]).trim_start_matches("0x"), 16).unwrap();
        let data = &calldata[at + 4..at + 4 + length];
        let anonymizer = felt::parse(text(&header["anonymizer"])).unwrap();
        let commitment = scope_commitment(
            &felt::parse(&self.address).unwrap(),
            &self.key(),
            &anonymizer,
            &name,
            Some(&nonce),
        );
        let mut payload = vec![
            json!("0x5ca1ab1e"),
            json!("0x3"),
            json!("0x0"),
            json!("0x1"),
            json!("0x1"),
            json!("0x1"),
            json!("0x3"),
            json!(fee_recipient),
            json!(STRK),
            json!("0x2a"),
            json!("0xb"),
            json!(felt::canonical(&anonymizer)),
            json!(format!("{:#x}", length + 1)),
            json!(felt::canonical(&commitment)),
        ];
        payload.extend(data.iter().cloned());
        let block = request["params"]["block_id"]["block_number"]
            .as_u64()
            .unwrap();
        let mut response = json!({"jsonrpc": "2.0", "id": request["id"], "result": {
            "l2_to_l1_messages": [{"from_address": self.pool, "to_address": "0x0", "payload": payload}],
            "proof": "cHJvb2Y=",
        }});
        bind_scripted_reply(&mut response, block);
        response
    }
}

/// The recorded quote exchange (fee 42 STRK at pool fee 0x2a), re-addressed to `id`.
fn quote(id: u64) -> Value {
    let fixture: Value = serde_json::from_str(
        include_str!("fixtures/extension-strk20-relay.jsonl")
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    let mut reply = fixture["calls"][0]["reply"].clone();
    reply["id"] = json!(id);
    reply
}

/// The answer the handler gives for a step, in the extension's shape where it has one.
/// `stray`: confirm again once the relay write is out, which must leave its outcome unknown.
fn replay(header: &Value, case: &Value, stray: bool) -> usize {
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
            Step::RelayExecute { .. } if stray => {
                let unknown = matches!(sweep.confirm(SUBMITTED_AT).unwrap(), Step::OutcomeUnknown);
                assert!(unknown && !sweep.cancel(), "{id}");
                return usize::MAX;
            }
            Step::RelayExecute { request } => {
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
    let exchanged: usize = sweeps.iter().map(|case| replay(header, case, false)).sum();
    // The twin-token line's 4 exchanges are `shadow_sweep_tests`' alone.
    assert_eq!(exchanged, 12);
}

#[test]
fn a_second_confirm_after_the_relay_write_leaves_its_outcome_unknown() {
    let lines = lines();
    let case = lines.iter().find(|l| !l["executed"].is_null()).unwrap();
    assert_eq!(replay(&lines[0], case, true), usize::MAX);
}
