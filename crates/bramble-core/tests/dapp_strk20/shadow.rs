use super::{http, request, rpc};
use bramble_core::{
    DappCard, DappReply, DappStrk20Reply, DappStrk20Step, NetworkId, PrivacyReply,
    Strk20ProofPurpose, Strk20ProofStep,
};
use serde_json::{json, Value};
use starknet_wallet_core::accounts::Ladder;
use starknet_wallet_core::privacy::hashes::compute_note_id;
use starknet_wallet_core::privacy::shadow_reads::scope_commitment;
use starknet_wallet_core::send::maturity_store::MATURITY_FILE;
use starknet_wallet_core::{compute_channel_key, felt, Felt, SecretFelt};

use crate::common::dapp::{code, connected, NOW, SITE};
use crate::wallet_privacy_support::{account_id, wallet, MAINNET_CHAIN, PASSWORD, PHRASE};

pub(super) const ANONYMIZER: &str =
    "0x4f33230dc57855c6e7eabe66dfa0fde82c5458fd0e54827cdb7cb4c474888a7";
pub(super) const STRK: &str = "0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
pub(super) const LABEL: &str = "checkout";
const NONCE: Felt = Felt::ONE;
/// The hash the relay reports for the write.
const RELAYED: &str = "0x5e77";

#[test]
fn approval_releases_the_commitment_only_after_saving_its_scope() {
    disclose(true);
    disclose(false);
}

fn disclose(commit_succeeds: bool) {
    let (dir, wallet) = wallet();
    let dapp = connected(&wallet);
    let account = account_id(&wallet, NetworkId::Mainnet);
    let (registered, pool) = viewing_public();
    let card = request(
        &dapp,
        "wallet_strk20ShadowAccountCommitment",
        Some(r#"{"dapp_name":"checkout","nonce":"0x1"}"#),
        43,
    );
    assert!(matches!(&dapp.pending_approvals(NOW)[0].card,
        DappCard::Strk20ShadowCommitment { label, nonce: Some(nonce), anonymizer, .. }
            if label == LABEL && nonce == "0x1" && anonymizer == ANONYMIZER));
    assert!(wallet
        .strk20_shadow_scopes(account.clone())
        .unwrap()
        .is_empty());
    let chain = expect_rpc(
        dapp.approve_strk20(card.clone(), NOW),
        Strk20ProofPurpose::ChainId,
    );
    let registration = expect_rpc(
        rpc(&dapp, &card, chain, json!(MAINNET_CHAIN)),
        Strk20ProofPurpose::Registration,
    );
    let DappStrk20Step::Prepare {
        step:
            Strk20ProofStep::Post {
                id,
                purpose: Strk20ProofPurpose::IncomingState,
                ..
            },
        ..
    } = rpc(&dapp, &card, registration, json!([registered]))
    else {
        panic!("expected commitment discovery");
    };
    let vault = dir.path().join("vault.json");
    let backup = dir.path().join("vault.test-backup");
    if !commit_succeeds {
        std::fs::rename(&vault, &backup).unwrap();
    }
    let DappStrk20Step::Settled { replies } = http(&dapp, &card, id, empty_walk()) else {
        panic!("expected disclosure to settle");
    };
    if !commit_succeeds {
        std::fs::rename(backup, vault).unwrap();
        assert_eq!(code(&replies[0].reply), 163);
        assert!(wallet.strk20_shadow_scopes(account).unwrap().is_empty());
        return;
    }
    let expected = commitment(&account, &pool, SITE);
    assert_ne!(
        expected,
        commitment(&account, &pool, "https://other.example")
    );
    assert_eq!(replies[0].request_id, 43);
    assert_eq!(
        replies[0].reply,
        DappReply::Result {
            json: json!(expected).to_string()
        }
    );
    wallet.lock();
    wallet.unlock(PASSWORD.into()).unwrap();
    let scopes = wallet.strk20_shadow_scopes(account).unwrap();
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes[0].origin, SITE);
    assert!(scopes[0].current);
    assert_eq!(scopes[0].nonces, ["0x1"]);
}

#[test]
fn shadow_invoke_reaches_the_relay_only_with_the_reviewed_commitment_and_exact_fee() {
    invoke(true, false, false);
    invoke(true, true, false);
    invoke(true, false, true);
    invoke(false, false, false);
}

/// What happens while the relay write is out, before its answer.
#[derive(Clone, Copy, PartialEq)]
enum During {
    Nothing,
    Withdraw,
    WithdrawAndCancel,
    Lock,
    Revoke,
}

// The write may land whatever became of the page, the session or the grant, so its answer is
// recorded. A page whose authorization went hears the unknown outcome, never the hash.
#[test]
fn a_dispatched_write_is_recorded_after_its_page_is_withdrawn() {
    invoke_during(true, false, false, During::Withdraw);
}

#[test]
fn a_dispatched_write_is_recorded_after_a_lock() {
    invoke_during(true, false, false, During::Lock);
}

#[test]
fn a_dispatched_write_is_recorded_after_its_grant_is_revoked() {
    invoke_during(true, false, false, During::Revoke);
}

#[test]
fn a_withdrawn_or_locked_write_without_an_answer_stays_unknown() {
    invoke_during(true, false, true, During::Withdraw);
    invoke_during(true, false, true, During::Lock);
}

#[test]
fn a_withdrawn_write_ends_on_cancel() {
    invoke_during(true, false, true, During::WithdrawAndCancel);
}

fn invoke(shadow: bool, tamper: bool, lose_reply: bool) {
    invoke_during(shadow, tamper, lose_reply, During::Nothing);
}

fn invoke_during(shadow: bool, tamper: bool, lose_reply: bool, during: During) {
    let (dir, wallet) = wallet();
    let dapp = connected(&wallet);
    let account = account_id(&wallet, NetworkId::Mainnet);
    let (registered, pool) = viewing_public();
    let action = if shadow {
        json!({
            "type":"shadow_account_invoke", "dapp_name":LABEL, "nonce":"0x1",
            "calls":[{"contract_address":"0x123","entry_point":"react","calldata":["0x5"]}],
            "collect_policy":{"type":"all"}
        })
    } else {
        json!({"type":"invoke", "contract":"0x123", "calldata":["${poolAddress}"]})
    };
    let card = request(
        &dapp,
        "wallet_strk20InvokeTransaction",
        Some(&json!({"actions":[action]}).to_string()),
        44,
    );
    let chain = expect_rpc(
        dapp.approve_strk20(card.clone(), NOW),
        Strk20ProofPurpose::ChainId,
    );
    let fee = expect_rpc(
        rpc(&dapp, &card, chain, json!(MAINNET_CHAIN)),
        Strk20ProofPurpose::PoolFee,
    );
    let DappStrk20Step::InvokeQuote { request } = rpc(&dapp, &card, fee, json!(["0x2a"])) else {
        panic!("expected relay quote");
    };
    // Use the extension's recorded quote wire exchange.
    let fixture: Value = serde_json::from_str(
        include_str!("../fixtures/extension-strk20-relay.jsonl")
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    let mut quote = fixture["calls"][0]["reply"].clone();
    quote["id"] = json!(request.id);
    let mut expected_quote = fixture["calls"][0]["body"].clone();
    expected_quote["id"] = json!(request.id);
    assert_eq!(
        serde_json::from_slice::<Value>(&request.body).unwrap(),
        expected_quote
    );
    let DappStrk20Step::InvokeFeeReview { fee } = http(&dapp, &card, request.id, quote) else {
        panic!("expected exact fee review");
    };
    assert_eq!(fee.amount, "42");
    assert_eq!(fee.token, STRK);
    let mut step = dapp.advance_strk20(
        card.clone(),
        DappStrk20Reply::ConfirmInvoke {
            unix_ms: 1_790_000_000_000,
        },
    );
    let replies = loop {
        step = match step {
            DappStrk20Step::Prepare {
                step: Strk20ProofStep::Rpc { id, purpose, .. },
                ..
            } => {
                let result = match purpose {
                    Strk20ProofPurpose::Maturity | Strk20ProofPurpose::BlockNumber => json!(7010),
                    Strk20ProofPurpose::Readiness => json!("0x123"),
                    Strk20ProofPurpose::Registration => json!([registered]),
                    Strk20ProofPurpose::PoolFee => json!(["0x2a"]),
                    Strk20ProofPurpose::PoolNonce => json!("0x2a"),
                    Strk20ProofPurpose::ProofValidity => json!(["0x100"]),
                    _ => panic!("unexpected RPC"),
                };
                rpc(&dapp, &card, id, result)
            }
            DappStrk20Step::Prepare {
                step:
                    Strk20ProofStep::Post {
                        id, purpose, body, ..
                    },
                ..
            } => {
                let result = match purpose {
                    Strk20ProofPurpose::OutgoingState => outgoing(&account, &pool, &registered),
                    Strk20ProofPurpose::IncomingState => fee_note(),
                    Strk20ProofPurpose::Prove => {
                        let request: Value = serde_json::from_slice(&body).unwrap();
                        let block = request["params"]["block_id"]["block_number"]
                            .as_u64()
                            .unwrap();
                        let invocation = if shadow {
                            let expected_name =
                                bramble_core::strk20::shadow_dapp_name(SITE, LABEL).unwrap();
                            let calldata = request["params"]["transaction"]["calldata"]
                                .as_array()
                                .unwrap();
                            assert!(calldata.windows(3).any(|items| items
                                == [
                                    json!("0x2"),
                                    json!(felt::canonical(&expected_name)),
                                    json!("0x1")
                                ]));
                            json!([
                                "0xb",
                                ANONYMIZER,
                                "0x7",
                                commitment(&account, &pool, SITE),
                                "0x1",
                                "0x123",
                                felt::canonical(&starknet_wallet_core::selector("react")),
                                "0x1",
                                if tamper { "0x6" } else { "0x5" },
                                "0x0",
                            ])
                        } else {
                            json!(["0xa", "0x123", "0x1", pool])
                        };
                        // Cairo's ServerAction span for WriteOnce, TransferTo and the invoke.
                        let payload = json!([
                            "0x5ca1ab1e",
                            "0x3",
                            "0x0",
                            "0x1",
                            "0x1",
                            "0x1",
                            "0x3",
                            fee.recipient,
                            STRK,
                            "0x2a",
                        ]);
                        let payload: Vec<Value> = payload
                            .as_array()
                            .unwrap()
                            .iter()
                            .chain(invocation.as_array().unwrap())
                            .cloned()
                            .collect();
                        let mut response = json!({
                            "jsonrpc":"2.0", "id":request["id"],
                            "result":{
                                "l2_to_l1_messages":[{"from_address":pool,"to_address":"0x0","payload":payload}],
                                "proof":"cHJvb2Y=",
                            }
                        });
                        crate::strk20_support::bind_scripted_reply(&mut response, block);
                        response
                    }
                    _ => panic!("unexpected POST"),
                };
                http(&dapp, &card, id, result)
            }
            DappStrk20Step::InvokeExecute { request } => {
                assert!(!tamper, "a changed invoke must never be dispatched");
                assert!(dir.path().join(MATURITY_FILE).exists());
                let scopes = wallet.strk20_shadow_scopes(account.clone()).unwrap();
                assert_eq!(scopes.len(), usize::from(shadow));
                if shadow {
                    assert_eq!(scopes[0].nonces, ["0x1"]);
                }
                match during {
                    During::Nothing => {}
                    During::Withdraw | During::WithdrawAndCancel => dapp.withdraw(vec![44]),
                    During::Lock => wallet.lock(),
                    During::Revoke => {
                        dapp.revoke_origin(SITE.into(), None).unwrap();
                    }
                }
                if during == During::WithdrawAndCancel {
                    dapp.cancel_strk20(card.clone())
                } else if lose_reply {
                    dapp.advance_strk20(
                        card.clone(),
                        DappStrk20Reply::Privacy {
                            reply: PrivacyReply::TransportFailure {
                                id: request.id,
                                now_ms: 0,
                            },
                        },
                    )
                } else {
                    http(
                        &dapp,
                        &card,
                        request.id,
                        json!({
                            "jsonrpc":"2.0","id":request.id,"result":{"transaction_hash":RELAYED}
                        }),
                    )
                }
            }
            DappStrk20Step::InvokeOutcomeUnknown { replies } => {
                assert!(lose_reply || matches!(during, During::Lock | During::Revoke));
                break replies;
            }
            DappStrk20Step::Settled { replies } => {
                assert!(!lose_reply && matches!(during, During::Nothing | During::Withdraw));
                break replies;
            }
            _ => panic!("unexpected approval step"),
        };
    };
    let recorded = !tamper && !lose_reply;
    if matches!(during, During::Withdraw | During::WithdrawAndCancel) {
        assert!(replies.is_empty());
    } else {
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].request_id, 44);
        if recorded && during == During::Nothing {
            assert!(matches!(replies[0].reply, DappReply::Result { .. }));
        } else {
            assert_eq!(code(&replies[0].reply), 163);
        }
    }
    // The flight is over: a second answer reaches nothing.
    assert!(matches!(rpc(&dapp, &card, 0, json!("0x0")),
        DappStrk20Step::Settled { replies } if replies.is_empty()));
    let journal = std::fs::read_to_string(dir.path().join(MATURITY_FILE)).ok();
    assert_eq!(journal.is_some(), !tamper);
    assert_eq!(
        journal.is_some_and(|journal| journal.contains(&format!("\"{RELAYED}\""))),
        recorded
    );
    if during == During::Lock {
        wallet.unlock(PASSWORD.into()).unwrap();
    }
    let rows = wallet.activity(account).unwrap();
    let summaries: Vec<_> = rows.iter().map(|row| row.summary.as_str()).collect();
    let one = format!("{SITE} submitted a private transaction (1 action)");
    let expected: &[&str] = if recorded { &[one.as_str()] } else { &[] };
    assert_eq!(summaries, expected);
    assert!(rows
        .iter()
        .all(|row| row.hash == RELAYED && row.submitted_at == 1_790_000_000_000));
}

pub(super) fn expect_rpc(step: DappStrk20Step, wanted: Strk20ProofPurpose) -> u64 {
    let DappStrk20Step::Prepare {
        step: Strk20ProofStep::Rpc { id, purpose, .. },
        ..
    } = step
    else {
        panic!("expected RPC");
    };
    assert_eq!(
        std::mem::discriminant(&purpose),
        std::mem::discriminant(&wanted)
    );
    id
}

pub(super) fn viewing_public() -> (String, String) {
    bramble_core::testing::strk20_viewing_public_key(PHRASE, Ladder::Account, 0, NetworkId::Mainnet)
        .unwrap()
}

fn commitment(account: &str, pool: &str, origin: &str) -> String {
    let name = bramble_core::strk20::shadow_dapp_name(origin, LABEL).unwrap();
    let key = bramble_core::testing::strk20_viewing_key(PHRASE, 0, MAINNET_CHAIN, pool).unwrap();
    let key = SecretFelt::new(felt::parse(&key).unwrap());
    let address = felt::parse(account.split_once(':').unwrap().1).unwrap();
    felt::canonical(&scope_commitment(
        &address,
        &key,
        &felt::parse(ANONYMIZER).unwrap(),
        &name,
        Some(&NONCE),
    ))
}

pub(super) fn empty_walk() -> Value {
    json!({
        "block_ref":7000, "channels":[], "notes":[], "subchannels":[],
        "cursor":{"channel_discovery_complete":true}
    })
}

fn outgoing(account: &str, pool: &str, registered: &str) -> Value {
    let address = account.split_once(':').unwrap().1;
    let own = felt::parse(address).unwrap();
    let key = bramble_core::testing::strk20_viewing_key(PHRASE, 0, MAINNET_CHAIN, pool).unwrap();
    let key = SecretFelt::new(felt::parse(&key).unwrap());
    let channel = compute_channel_key(&own, &key, &own, &felt::parse(registered).unwrap());
    json!({
        "block_ref":7000, "channels":[{
            "recipient_addr":address,"recipient_public_key":registered,
            "channel_key":channel.expose_secret_hex().as_str(),
        }],
        "subchannels":[], "cursor":{"channel_discovery_complete":true,"total_n_channels":1}
    })
}

fn fee_note() -> Value {
    let channel_key = SecretFelt::new(Felt::from(119u64));
    let note = compute_note_id(&channel_key, &felt::parse(STRK).unwrap(), 0);
    json!({
        "block_ref":7000, "channels":[{"sender_addr":"0x123","channel_key":"0x77"}],
        "notes":[{"amount":"42","block_number":7000,"index":0,"note_id":felt::canonical(&note),
            "salt":"101","sender_addr":"0x123","token":STRK}],
        "subchannels":[], "cursor":{"channel_discovery_complete":true}
    })
}
