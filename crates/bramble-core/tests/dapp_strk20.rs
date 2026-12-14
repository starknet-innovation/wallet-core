#![cfg(feature = "testing")]

use bramble_core::{
    DappCard, DappReply, DappSession, DappStrk20Reply, DappStrk20Step, NetworkId, PrivacyPurpose,
    PrivacyReply, PrivacyStep, Strk20ProofPurpose, Strk20ProofStep,
};
use serde_json::json;

use crate::common::dapp::{code, connected, pending_id, NOW, SITE};
use crate::wallet_privacy_support::{wallet, MAINNET_CHAIN, PASSWORD};

fn request(dapp: &DappSession, method: &str, params: Option<&str>, id: u64) -> String {
    pending_id(
        dapp.request(
            SITE.into(),
            method.into(),
            params.map(str::to_owned),
            NetworkId::Mainnet,
            id,
        )
        .unwrap(),
    )
}

fn rpc(dapp: &DappSession, card: &str, id: u64, result: serde_json::Value) -> DappStrk20Step {
    dapp.advance_strk20(
        card.into(),
        DappStrk20Reply::Privacy {
            reply: PrivacyReply::Rpc {
                id,
                now_ms: 0,
                body: json!({"jsonrpc":"2.0","id":id,"result":result}).to_string(),
            },
        },
    )
}

fn http(dapp: &DappSession, card: &str, id: u64, result: serde_json::Value) -> DappStrk20Step {
    dapp.advance_strk20(
        card.into(),
        DappStrk20Reply::Privacy {
            reply: PrivacyReply::Http {
                id,
                now_ms: 0,
                status: 200,
                body: result.to_string().into_bytes(),
            },
        },
    )
}

#[test]
fn balance_disclosure_is_one_time_and_limited_to_the_reviewed_tokens() {
    let (_dir, wallet) = wallet();
    let dapp = connected(&wallet);
    let card = request(
        &dapp,
        "wallet_strk20Balances",
        Some(r#"{"tokens":["0x9","0x0001"],"valid_until":1234,"api_version":"0.10.5"}"#),
        1,
    );
    let listed = dapp.pending_approvals(NOW);
    assert!(
        matches!(&listed[0].card, DappCard::Strk20Balances { tokens, .. }
        if tokens == &["0x9", "0x0001"])
    );
    assert!(matches!(rpc(&dapp, &card, 0, json!(MAINNET_CHAIN)),
        DappStrk20Step::Settled { replies } if replies.is_empty()));

    let DappStrk20Step::Read {
        step: PrivacyStep::Rpc { id, .. },
        ..
    } = dapp.approve_strk20(card.clone(), NOW)
    else {
        panic!("expected chain check");
    };
    // The site's disclosure resolves the same context: the pool's key first.
    let DappStrk20Step::Read {
        step:
            PrivacyStep::Rpc {
                id,
                purpose: PrivacyPurpose::PoolKey,
                ..
            },
        ..
    } = rpc(&dapp, &card, id, json!(MAINNET_CHAIN))
    else {
        panic!("expected the pool-key check");
    };
    let DappStrk20Step::Read {
        step:
            PrivacyStep::Post {
                id,
                purpose: PrivacyPurpose::PreflightCheck,
                ..
            },
        ..
    } = rpc(&dapp, &card, id, json!(["0x0"]))
    else {
        panic!("expected preflight");
    };
    let DappStrk20Step::Read {
        step:
            PrivacyStep::Post {
                id,
                purpose: PrivacyPurpose::IncomingState,
                ..
            },
        ..
    } = http(&dapp, &card, id, json!({ "sender_registered": true }))
    else {
        panic!("expected incoming balances");
    };
    let DappStrk20Step::Settled { replies } = http(
        &dapp,
        &card,
        id,
        json!({
            "block_ref": 7000, "channels": [{"sender_addr":"0x2","channel_key":"0x3"}],
            "notes": [
                {"sender_addr":"0x2","token":"0x9","amount":"0x12","salt":"0x1"},
                {"sender_addr":"0x2","token":"0x3","amount":"0x99","salt":"0x2"}
            ],
            "cursor": {"channel_discovery_complete": true},
        }),
    ) else {
        panic!("expected balances");
    };
    assert_eq!(replies[0].request_id, 1);
    assert_eq!(
        replies[0].reply,
        DappReply::Result {
            json: r#"[{"token":"0x9","balance":"0x12"},{"token":"0x0001","balance":"0x0"}]"#.into()
        }
    );
    assert!(matches!(dapp.approve_strk20(card, NOW),
        DappStrk20Step::Settled { replies } if replies.is_empty()));
}

#[test]
fn navigation_and_a_new_unlock_end_approved_work() {
    let (_dir, wallet) = wallet();
    let dapp = connected(&wallet);
    let card = request(&dapp, "mc_strk20Register", None, 1);
    assert!(matches!(
        dapp.pending_approvals(NOW)[0].card,
        DappCard::Strk20Register { .. }
    ));
    let DappStrk20Step::Prepare {
        step:
            Strk20ProofStep::Rpc {
                id,
                purpose: Strk20ProofPurpose::ChainId,
                ..
            },
        ..
    } = dapp.approve_strk20(card.clone(), NOW)
    else {
        panic!("expected chain check");
    };
    dapp.withdraw(vec![1]);
    assert!(matches!(rpc(&dapp, &card, id, json!(MAINNET_CHAIN)),
        DappStrk20Step::Settled { replies } if replies.is_empty()));

    let stale = request(&dapp, "mc_strk20Register", None, 2);
    wallet.lock();
    wallet.unlock(PASSWORD.into()).unwrap();
    assert!(matches!(dapp.approve_strk20(stale, NOW),
        DappStrk20Step::Settled { replies } if replies[0].request_id == 2 && code(&replies[0].reply) == 163));

    let fresh = request(&dapp, "mc_strk20Register", None, 3);
    assert!(matches!(
        dapp.approve_strk20(fresh, NOW),
        DappStrk20Step::Prepare { .. }
    ));
}

#[test]
fn registration_holds_the_original_page_through_the_exact_fee_review() {
    use bramble_core::{SendStep, StepReply};
    use serde_json::Value;
    use starknet_wallet_core::send::maturity_store::MATURITY_FILE;

    let (dir, wallet) = wallet();
    let dapp = connected(&wallet);
    let card = request(&dapp, "mc_strk20Register", None, 42);
    let advance_send = |reply| dapp.advance_strk20(card.clone(), DappStrk20Reply::Send { reply });
    let mut step = dapp.approve_strk20(card.clone(), NOW);
    let mut pool = None;
    let step = loop {
        step = match step {
            DappStrk20Step::Prepare {
                step:
                    Strk20ProofStep::Rpc {
                        id, body, purpose, ..
                    },
                ..
            } => {
                let answer = match purpose {
                    Strk20ProofPurpose::ChainId => json!(MAINNET_CHAIN),
                    Strk20ProofPurpose::Maturity => json!(7010),
                    Strk20ProofPurpose::Readiness => json!("0x123"),
                    Strk20ProofPurpose::Registration => {
                        let request: Value = serde_json::from_str(&body).unwrap();
                        pool = Some(request["params"]["request"]["contract_address"].clone());
                        json!(["0x0"])
                    }
                    Strk20ProofPurpose::PoolFee => json!(["0x2a"]),
                    Strk20ProofPurpose::PoolNonce => json!("0x2a"),
                    _ => panic!("unexpected proof RPC"),
                };
                rpc(&dapp, &card, id, answer)
            }
            DappStrk20Step::Prepare {
                step:
                    Strk20ProofStep::Post {
                        id, body, purpose, ..
                    },
                ..
            } => {
                let answer = match purpose {
                    Strk20ProofPurpose::OutgoingState => json!({
                        "block_ref":7000, "channels":[], "subchannels":[],
                        "cursor":{"channel_discovery_complete":true,"total_n_channels":0},
                    }),
                    Strk20ProofPurpose::Prove => {
                        let request: Value = serde_json::from_slice(&body).unwrap();
                        let block = request["params"]["block_id"]["block_number"]
                            .as_u64()
                            .unwrap();
                        let mut response = json!({
                            "jsonrpc":"2.0", "id":request["id"],
                            "result":{
                                "l2_to_l1_messages":[{"from_address":pool, "payload":["0x5ca1ab1e","0x0"], "to_address":"0x0"}],
                                "proof":"cHJvb2Y=",
                            }
                        });
                        crate::strk20_support::bind_scripted_reply(&mut response, block);
                        response
                    }
                    _ => panic!("unexpected proof POST"),
                };
                http(&dapp, &card, id, answer)
            }
            other => break other,
        };
    };

    let transcript = &crate::strk20_invoke_parity::of_kind("rpc")[1];
    let follow_reads = |mut step: DappStrk20Step, phase: &str| {
        while let DappStrk20Step::Send {
            step:
                SendStep::Rpc {
                    id,
                    ref body,
                    is_write: false,
                    ..
                },
            ..
        } = step
        {
            let method = serde_json::from_str::<Value>(body).unwrap()["method"].clone();
            let row = transcript[phase]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["body"]["method"] == method)
                .unwrap();
            step = advance_send(crate::strk20_invoke_parity::reply(id, &row["reply"]));
        }
        step
    };

    let DappStrk20Step::FeeReview { review } = follow_reads(step, "review") else {
        panic!("expected fee review");
    };
    assert!(review.can_confirm);
    assert!(!dir.path().join(MATURITY_FILE).exists());
    assert!(matches!(dapp.approve_strk20(card.clone(), NOW),
        DappStrk20Step::Settled { replies } if replies.is_empty()));

    let DappStrk20Step::Send {
        step: SendStep::Rpc {
            id, is_write: true, ..
        },
        ..
    } = follow_reads(advance_send(StepReply::Confirm), "submit")
    else {
        panic!("expected registration submission");
    };
    let journal: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join(MATURITY_FILE)).unwrap()).unwrap();
    let hash = &journal[0]["transactionHash"];
    assert!(hash.is_string());
    let DappStrk20Step::Settled { replies } = advance_send(StepReply::Rpc {
        id,
        now_ms: 0,
        status: None,
        url: None,
        body: json!({"jsonrpc":"2.0","id":id,"result":{"transaction_hash":hash}}).to_string(),
    }) else {
        panic!("expected the original page's settlement");
    };
    assert_eq!(replies[0].request_id, 42);
    let DappReply::Result { json } = &replies[0].reply else {
        panic!("expected hash");
    };
    let result: Value = serde_json::from_str(json).unwrap();
    assert_eq!(
        starknet_wallet_core::felt::parse(result["transaction_hash"].as_str().unwrap()),
        starknet_wallet_core::felt::parse(hash.as_str().unwrap())
    );
}

#[test]
fn expiry_and_account_changes_stop_strk20_work() {
    let clock = crate::common::FakeClock::new();
    let (_dir, wallet) = crate::wallet_privacy_support::wallet_with_clock(clock.clone());
    let dapp = connected(&wallet);

    let expired = request(&dapp, "mc_strk20Register", None, 1);
    clock.advance(bramble_core::dapp::DAPP_QUEUE_LIMITS.ttl_ms + 1);
    let replies = dapp.settle_expired();
    assert_eq!(replies[0].request_id, 1);
    assert_eq!(code(&replies[0].reply), 113);
    assert!(matches!(dapp.approve_strk20(expired, NOW),
        DappStrk20Step::Settled { replies } if replies.is_empty()));

    let card = request(&dapp, "wallet_strk20Balances", Some(r#"{"tokens":[]}"#), 2);
    let DappStrk20Step::Read {
        step: PrivacyStep::Rpc { id, .. },
        ..
    } = dapp.approve_strk20(card.clone(), NOW)
    else {
        panic!("expected chain check");
    };
    wallet.ensure_network_account(NetworkId::Sepolia).unwrap();
    assert!(matches!(rpc(&dapp, &card, id, json!(MAINNET_CHAIN)),
        DappStrk20Step::Settled { replies } if replies[0].request_id == 2 && code(&replies[0].reply) == 163));
}

#[path = "dapp_strk20/shadow.rs"]
mod shadow;

#[path = "dapp_strk20/notice.rs"]
mod notice;

/// Drives an approved registration card to its registry read and answers it with `key`.
fn registered_answer(dapp: &DappSession, card: &str, key: &str) -> DappReply {
    let mut step = dapp.approve_strk20(card.into(), NOW);
    loop {
        step = match step {
            DappStrk20Step::Prepare {
                step: Strk20ProofStep::Rpc { id, purpose, .. },
                ..
            } => {
                let answer = match purpose {
                    Strk20ProofPurpose::ChainId => json!(MAINNET_CHAIN),
                    Strk20ProofPurpose::Maturity => json!(7010),
                    Strk20ProofPurpose::Readiness => json!("0x123"),
                    Strk20ProofPurpose::Registration => json!([key]),
                    _ => panic!("unexpected proof RPC"),
                };
                rpc(dapp, card, id, answer)
            }
            DappStrk20Step::Settled { mut replies } => return replies.remove(0).reply,
            _ => panic!("expected the registry read, then the answer"),
        }
    }
}

/// The spec `register` (`wallet_strk20InvokeTransaction` with one `register` action) on an
/// account already registered, here or by another wallet, is the extension's
/// `STRK20_ALREADY_REGISTERED`: 114 with no data. `mc_strk20Register` keeps 163 for another
/// wallet's registration (A19; `extension-strk20-requests.jsonl`'s `register` block).
#[test]
fn the_spec_register_on_a_registered_account_is_an_invalid_request() {
    let (own, _) = bramble_core::testing::strk20_viewing_public_key(
        crate::wallet_privacy_support::PHRASE,
        starknet_wallet_core::accounts::Ladder::Account,
        0,
        NetworkId::Mainnet,
    )
    .unwrap();
    let spec = Some(r#"{"actions":[{"type":"register"}]}"#);
    for (method, params, key, expected) in [
        ("wallet_strk20InvokeTransaction", spec, own.as_str(), 114),
        ("wallet_strk20InvokeTransaction", spec, "0x1", 114),
        ("mc_strk20Register", None, "0x1", 163),
    ] {
        let (_dir, wallet) = wallet();
        let dapp = connected(&wallet);
        let card = request(&dapp, method, params, 7);
        let reply = registered_answer(&dapp, &card, key);
        assert_eq!(code(&reply), expected, "{method} {key}");
        if let DappReply::Error { data, .. } = &reply {
            assert_eq!(data, &None, "{method} {key}");
        }
    }
}
