//! Drives the single-use mobile review and relay boundary with scripted service answers.

#![cfg(feature = "testing")]

use std::sync::Arc;

use bramble_core::{
    NetworkId, PrivacyPurpose, PrivacyReply, PrivacyStep, Strk20ProofPurpose, Strk20ProofStep,
    Strk20SpendError, Strk20SpendKind, Strk20SpendSession, Strk20SpendStep as Step, WalletCore,
};
use serde_json::{json, Value};
use starknet_wallet_core::accounts::Ladder;
use starknet_wallet_core::privacy::hashes::compute_note_id;
use starknet_wallet_core::send::maturity_store::MATURITY_FILE;
use starknet_wallet_core::{compute_channel_key, felt, Felt, SecretFelt};

use crate::strk20_support::scripted_facts;
use crate::wallet_privacy_support::{account_id, only_row, wallet, MAINNET_CHAIN, NOW, PHRASE};

const STRK: &str = "0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
const ETH: &str = "0x49d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7";
const RECIPIENT: &str = "0x123";
const FEE_RECIPIENT: &str = "0x789";
const RELAY: &str = "https://wallet.nodes.starknet.org/api/strk20/paymaster";

fn rpc(id: u64, result: Value) -> PrivacyReply {
    PrivacyReply::Rpc {
        id,
        body: response(id, result).to_string(),
        now_ms: NOW,
    }
}

fn response(id: u64, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn http(id: u64, status: u16, result: Value) -> PrivacyReply {
    PrivacyReply::Http {
        id,
        status,
        body: result.to_string().into_bytes(),
        now_ms: NOW,
    }
}

fn fixture(kind: Strk20SpendKind) -> Value {
    let kind = match kind {
        Strk20SpendKind::PrivateSend => "transfer",
        Strk20SpendKind::Unshield => "withdraw",
    };
    include_str!("fixtures/extension-strk20-relay.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|row| row["kind"] == kind)
        .unwrap()
}

struct Script {
    account: String,
    own_key: String,
    pool: String,
    kind: Strk20SpendKind,
    token: &'static str,
    recipient_key: &'static str,
    balance: u64,
    pool_fee: &'static str,
    reject_preferred: bool,
    corrupt_facts: bool,
    relay_pool_fee: &'static str,
    proof_validity: &'static str,
}

impl Script {
    fn new(core: &WalletCore, kind: Strk20SpendKind) -> Self {
        let account = account_id(core, NetworkId::Mainnet);
        let (own_key, pool) = bramble_core::testing::strk20_viewing_public_key(
            PHRASE,
            Ladder::Account,
            0,
            NetworkId::Mainnet,
        )
        .unwrap();
        Self {
            account,
            own_key,
            pool,
            kind,
            token: STRK,
            recipient_key: "0x456",
            balance: 47,
            pool_fee: "0x2a",
            reject_preferred: false,
            corrupt_facts: false,
            relay_pool_fee: "0x2a",
            proof_validity: "0x100",
        }
    }

    fn open(&self, core: &Arc<WalletCore>) -> Arc<Strk20SpendSession> {
        let core = core.clone();
        let amount = "0.000000000000000005".into();
        match self.kind {
            Strk20SpendKind::PrivateSend => core.prepare_strk20_private_send(
                self.account.clone(),
                self.token.into(),
                amount,
                RECIPIENT.into(),
            ),
            Strk20SpendKind::Unshield => core.prepare_strk20_unshield(
                self.account.clone(),
                self.token.into(),
                amount,
                RECIPIENT.into(),
            ),
        }
        .unwrap()
    }

    fn address(&self) -> &str {
        self.account.split_once(':').unwrap().1
    }

    fn notes(&self) -> Value {
        let mut notes = vec![self.note(self.token, self.balance)];
        if self.token != STRK {
            notes.push(self.note(STRK, 42));
        }
        json!({
            "block_ref": 7000, "channels": [{"sender_addr": RECIPIENT, "channel_key": "0x77"}],
            "cursor": {"channel_discovery_complete": true},
            "notes": notes, "subchannels": [],
        })
    }

    fn note(&self, token: &str, amount: u64) -> Value {
        let key = SecretFelt::new(Felt::from(0x77u64));
        let id = compute_note_id(&key, &felt::parse(token).unwrap(), 0);
        json!({
            "amount": amount.to_string(), "block_number": 7000, "index": 0,
            "note_id": felt::canonical(&id), "salt": "101", "sender_addr": RECIPIENT, "token": token,
        })
    }

    fn outgoing(&self) -> Value {
        let viewing =
            bramble_core::testing::strk20_viewing_key(PHRASE, 0, MAINNET_CHAIN, &self.pool)
                .map(|key| SecretFelt::new(Felt::from_hex(&key).unwrap()))
                .unwrap();
        let own = felt::parse(self.address()).unwrap();
        let own_key = felt::parse(&self.own_key).unwrap();
        let channel = compute_channel_key(&own, &viewing, &own, &own_key);
        let mut channels = vec![json!({
            "recipient_addr": self.address(), "recipient_public_key": self.own_key,
            "channel_key": channel.expose_secret_hex().as_str(),
        })];
        if self.kind == Strk20SpendKind::PrivateSend {
            channels.push(json!({
                "recipient_addr": RECIPIENT, "recipient_public_key": self.recipient_key,
                "channel_key": "0x1", "precomputed": true,
            }));
        }
        json!({
            "block_ref": 7000, "channels": channels, "subchannels": [],
            "cursor": {"channel_discovery_complete": true, "total_n_channels": 1},
        })
    }

    fn quote(&self, id: u64, url: &str, body: &[u8]) -> PrivacyReply {
        assert_eq!(url, RELAY);
        let body: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(
            body,
            json!({
                "jsonrpc": "2.0", "id": id, "method": "paymaster_buildTransaction",
                "params": {
                    "transaction": {"type": "apply_action", "apply_action": {"pool_address": self.pool}},
                    "parameters": {
                        "version": "0x1", "fee_mode": {
                            "mode": "sponsored_private",
                            "pool_fee_token": body["params"]["parameters"]["fee_mode"]["pool_fee_token"],
                            "tip": "normal",
                        }
                    },
                },
            })
        );
        let parameters = &body["params"]["parameters"];
        let token = parameters["fee_mode"]["pool_fee_token"].as_str().unwrap();
        if self.reject_preferred && token == ETH {
            return http(
                id,
                200,
                json!({
                    "jsonrpc": "2.0", "id": id, "error": {"code": 151, "message": "unsupported"},
                }),
            );
        }
        assert_eq!(
            token,
            if self.reject_preferred {
                STRK
            } else {
                self.token
            }
        );
        if self.token == STRK {
            let row = fixture(self.kind);
            let mut expected = row["calls"][0]["body"].clone();
            expected["id"] = json!(id);
            assert_eq!(body, expected);
            let mut reply = row["calls"][0]["reply"].clone();
            reply["id"] = json!(id);
            return http(id, 200, reply);
        }
        http(
            id,
            200,
            response(
                id,
                json!({
                    "type": "apply_action", "parameters": parameters,
                    "fee": {
                        "estimated_fee_in_strk": "0x1", "gas_token_price_in_strk": "0x2",
                        "suggested_max_fee_in_strk": "0x3",
                    },
                    "fee_action": {"type": "withdraw", "recipient": FEE_RECIPIENT,
                        "token": token, "amount": self.pool_fee},
                }),
            ),
        )
    }

    fn proof(&self, id: u64, request: Value) -> PrivacyReply {
        let tx = &request["params"]["transaction"];
        assert_eq!(tx["signature"].as_array().unwrap().len(), 2);
        let calldata = tx["calldata"].as_array().unwrap();
        assert!(calldata.windows(4).any(|span| span
            == [
                json!("0x7"),
                json!(FEE_RECIPIENT),
                json!(STRK),
                json!("0x2a")
            ]));
        let is_unshield = self.kind == Strk20SpendKind::Unshield;
        let user_span = if is_unshield {
            vec![json!("0x7"), json!(RECIPIENT), json!(STRK), json!("0x5")]
        } else {
            vec![
                json!("0x3"),
                json!(RECIPIENT),
                json!(self.recipient_key),
                json!(STRK),
                json!("0x5"),
            ]
        };
        assert!(calldata
            .windows(user_span.len())
            .any(|span| span == user_span));
        let row = fixture(self.kind);
        let proof = &row["proof"];
        let block = request["params"]["block_id"]["block_number"]
            .as_u64()
            .unwrap();
        let mut facts = scripted_facts(&self.pool, block, &proof["output"]);
        if self.corrupt_facts {
            facts[8] = json!("0x0");
        }
        http(
            id,
            200,
            response(
                request["id"].as_u64().unwrap(),
                json!({
                    "l2_to_l1_messages": [{"from_address": self.pool, "to_address": "0x0", "payload": proof["output"]}],
                    "proof": proof["data"], "proof_facts": facts,
                }),
            ),
        )
    }

    fn drive(
        &self,
        session: &Strk20SpendSession,
        mut step: Step,
        confirming: bool,
    ) -> Result<Step, Strk20SpendError> {
        loop {
            let reply = match step {
                Step::Proof {
                    step:
                        Strk20ProofStep::Rpc {
                            id, body, purpose, ..
                        },
                } => {
                    let request: Value = serde_json::from_str(&body).unwrap();
                    let value = match purpose {
                        Strk20ProofPurpose::ChainId => json!(MAINNET_CHAIN),
                        Strk20ProofPurpose::Readiness => json!("0x321"),
                        Strk20ProofPurpose::Maturity => {
                            if request["method"] != "starknet_blockNumber" {
                                return Ok(Step::Proof {
                                    step: Strk20ProofStep::Rpc {
                                        id,
                                        body,
                                        purpose,
                                        deadline_ms: 0,
                                        max_response_bytes: 0,
                                    },
                                });
                            }
                            json!(7010)
                        }
                        Strk20ProofPurpose::Registration => {
                            let subject = &request["params"]["request"]["calldata"][0];
                            if subject == RECIPIENT {
                                assert!(matches!(self.kind, Strk20SpendKind::PrivateSend));
                                json!([self.recipient_key])
                            } else {
                                assert_eq!(subject, self.address());
                                json!([self.own_key])
                            }
                        }
                        Strk20ProofPurpose::PoolNonce => json!("0x2a"),
                        Strk20ProofPurpose::PoolFee => json!([self.relay_pool_fee]),
                        Strk20ProofPurpose::ProofValidity => json!([self.proof_validity]),
                        Strk20ProofPurpose::BlockNumber => json!(7010),
                        _ => panic!("unexpected RPC"),
                    };
                    rpc(id, value)
                }
                Step::Proof {
                    step:
                        Strk20ProofStep::Post {
                            id, purpose, body, ..
                        },
                } => {
                    assert!(confirming, "proof requests require confirmation");
                    match purpose {
                        Strk20ProofPurpose::OutgoingState => http(id, 200, self.outgoing()),
                        Strk20ProofPurpose::IncomingState => http(id, 200, self.notes()),
                        Strk20ProofPurpose::Prove => {
                            self.proof(id, serde_json::from_slice(&body).unwrap())
                        }
                        _ => panic!("unexpected proof request"),
                    }
                }
                Step::BalanceRead {
                    step: PrivacyStep::Rpc { id, purpose, .. },
                    ..
                } => rpc(
                    id,
                    match purpose {
                        PrivacyPurpose::ChainId => json!(MAINNET_CHAIN),
                        PrivacyPurpose::PoolFee => json!([self.pool_fee]),
                        _ => panic!("unexpected balance RPC"),
                    },
                ),
                Step::BalanceRead {
                    step: PrivacyStep::Post { id, purpose, .. },
                    ..
                } => http(
                    id,
                    200,
                    match purpose {
                        PrivacyPurpose::PreflightCheck => {
                            json!({"block_ref": 7000, "sender_registered": true})
                        }
                        PrivacyPurpose::IncomingState => self.notes(),
                        _ => panic!("unexpected balance POST"),
                    },
                ),
                Step::Price { id, url, .. } => {
                    let address = if url.contains(STRK) { STRK } else { ETH };
                    http(id, 200, json!({address: {"usd": 1, "eur": 1, "gbp": 1}}))
                }
                Step::RelayQuote { id, url, body, .. } => {
                    assert!(!confirming);
                    self.quote(id, &url, &body)
                }
                terminal => return Ok(terminal),
            };
            step = session.advance(reply)?;
        }
    }

    fn review(&self, session: &Strk20SpendSession) -> Result<Step, Strk20SpendError> {
        self.drive(
            session,
            session.advance(PrivacyReply::Start { now_ms: NOW })?,
            false,
        )
    }
}

#[test]
fn each_action_uses_its_exact_review_and_journals_before_handoff() {
    for kind in [Strk20SpendKind::PrivateSend, Strk20SpendKind::Unshield] {
        let (dir, core) = wallet();
        let script = Script::new(&core, kind);
        let session = script.open(&core);
        assert!(session.confirm(NOW).is_err());
        let Step::Review { review } = script.review(&session).unwrap() else {
            panic!("expected review")
        };
        assert_eq!(review.recipient, RECIPIENT);
        assert_eq!(review.fee_recipient, FEE_RECIPIENT);
        assert_eq!(review.amount, "0.000000000000000005");
        assert_eq!(review.fee_amount, "0.000000000000000042");
        assert_eq!(
            review.withdrawal_is_public,
            kind == Strk20SpendKind::Unshield
        );
        assert_eq!(
            review.fee_reveals_sent_asset,
            kind == Strk20SpendKind::PrivateSend
        );
        let first = session.confirm(NOW).unwrap();
        assert!(session.confirm(NOW).is_err());
        let contender = script.open(&core);
        assert!(matches!(
            script.review(&contender).unwrap(),
            Step::Review { .. }
        ));
        assert!(contender.confirm(NOW).is_err());
        let Step::RelayExecute { id, url, body, .. } = script.drive(&session, first, true).unwrap()
        else {
            panic!("expected relay write");
        };
        assert_eq!(url, RELAY);
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["id"], id);
        assert_eq!(body["method"], "paymaster_executeTransaction");
        let row = fixture(kind);
        let mut expected = row["calls"][1]["body"].clone();
        expected["id"] = json!(id);
        expected["params"]["transaction"]["apply_action"]["proof_facts"] =
            scripted_facts(&script.pool, 7000, &row["proof"]["output"]);
        assert_eq!(body, expected);
        let journal = dir.path().join(MATURITY_FILE);
        let record = || serde_json::from_slice::<Value>(&std::fs::read(&journal).unwrap()).unwrap();
        assert_eq!(record()[0]["state"], "submitting");
        assert_eq!(record()[0]["writeOnceSlots"], row["claimSlots"]);
        assert!(matches!(
            session.advance(http(id, 200, response(id, json!({"transaction_hash": "0xabc"})))).unwrap(),
            Step::Submitted { transaction_hash } if transaction_hash == "0xabc"
        ));
        assert_eq!(record()[0]["transactionHash"], "0xabc");
        assert_eq!(record()[0]["writeOnceSlots"], row["claimSlots"]);
        let to = format!(" to 0x{:0>64}", "123");
        let summary = match kind {
            Strk20SpendKind::PrivateSend => "Send 0.000000000000000005 STRK privately".into(),
            Strk20SpendKind::Unshield => format!("Unshield 0.000000000000000005 STRK{to}"),
        };
        let (amount, token) = (Some("0.000000000000000005".into()), Some("STRK".into()));
        let expected = (summary, amount, token, Some(RECIPIENT.into()));
        assert_eq!(only_row(&core, script.account.clone()), expected);
    }
}

#[test]
fn rejects_a_same_token_shortfall_and_changed_recipient_key() {
    let (_dir, core) = wallet();
    let mut script = Script::new(&core, Strk20SpendKind::PrivateSend);
    script.balance = 46;
    let session = script.open(&core);
    assert!(matches!(
        script.review(&session),
        Err(Strk20SpendError::InsufficientFunds)
    ));

    script.balance = 47;
    let session = script.open(&core);
    assert!(matches!(
        script.review(&session).unwrap(),
        Step::Review { .. }
    ));
    script.recipient_key = "0x987";
    assert!(matches!(
        script.drive(&session, session.confirm(NOW).unwrap(), true),
        Err(Strk20SpendError::ReviewChanged)
    ));
}

#[test]
fn an_explicit_token_refusal_falls_back_before_review() {
    let (_dir, core) = wallet();
    let mut script = Script::new(&core, Strk20SpendKind::Unshield);
    script.token = ETH;
    script.reject_preferred = true;
    let session = script.open(&core);
    let Step::Review { review } = script.review(&session).unwrap() else {
        panic!("expected review")
    };
    assert_eq!(review.token_symbol, "ETH");
    assert_eq!(review.fee_symbol, "STRK");
}

#[path = "strk20_private_spend/recovery.rs"]
mod recovery;
