//! The mobile entry point over an actual unlocked vault and scripted RPC and service replies.
#![cfg(feature = "testing")]

use bramble_core::{
    NetworkId, PrivacyError, PrivacyReply, SendStep, StepReply, Strk20MaturityError,
    Strk20ProofError, Strk20ProofPurpose, Strk20ProofSession, Strk20ProofStep,
};
use serde_json::{json, Value};

use crate::wallet_privacy_support::{account_id, wallet, MAINNET_CHAIN, NOW, PASSWORD, PHRASE};

fn start() -> PrivacyReply {
    PrivacyReply::Start { now_ms: NOW }
}

fn rpc(id: u64, result: Value) -> PrivacyReply {
    PrivacyReply::Rpc {
        id,
        body: json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string(),
        now_ms: NOW,
    }
}

fn rpc_step(step: Strk20ProofStep, check: impl FnOnce(Strk20ProofPurpose)) -> (u64, Value) {
    let Strk20ProofStep::Rpc {
        id,
        body,
        purpose,
        deadline_ms,
        max_response_bytes,
    } = step
    else {
        panic!("expected a public RPC step");
    };
    check(purpose);
    assert_eq!(deadline_ms, 1_030_000);
    assert_eq!(max_response_bytes, 65_536);
    (id, serde_json::from_str(&body).unwrap())
}

fn registration_read(session: &Strk20ProofSession) -> (u64, String) {
    let (chain, _) = rpc_step(session.advance(start()).unwrap(), |purpose| {
        assert!(matches!(purpose, Strk20ProofPurpose::ChainId));
    });
    let (tip, _) = rpc_step(
        session.advance(rpc(chain, json!(MAINNET_CHAIN))).unwrap(),
        |purpose| {
            assert!(matches!(purpose, Strk20ProofPurpose::Maturity));
        },
    );
    let (ready, request) = rpc_step(session.advance(rpc(tip, json!(7010))).unwrap(), |purpose| {
        assert!(matches!(purpose, Strk20ProofPurpose::Readiness));
    });
    assert_eq!(request["params"]["block_id"]["block_number"], 7000);
    let (registration, request) = rpc_step(
        session.advance(rpc(ready, json!("0x123"))).unwrap(),
        |purpose| {
            assert!(matches!(purpose, Strk20ProofPurpose::Registration));
        },
    );
    (
        registration,
        request["params"]["request"]["contract_address"]
            .as_str()
            .unwrap()
            .into(),
    )
}

#[test]
fn registration_hands_the_proof_and_live_claim_to_the_journaled_send_plan() {
    let (dir, core) = wallet();
    let account = account_id(&core, NetworkId::Mainnet);
    let session = core
        .clone()
        .prepare_strk20_registration(account.clone())
        .unwrap();
    let (registration, pool) = registration_read(&session);
    let (fee, _) = rpc_step(
        session.advance(rpc(registration, json!(["0x0"]))).unwrap(),
        |purpose| {
            assert!(matches!(purpose, Strk20ProofPurpose::PoolFee));
        },
    );
    let Strk20ProofStep::Post {
        id,
        url,
        purpose: Strk20ProofPurpose::OutgoingState,
        ..
    } = session.advance(rpc(fee, json!(["0x2a"]))).unwrap()
    else {
        panic!("expected outgoing discovery");
    };
    assert!(url.starts_with("https://wallet.nodes.starknet.org/api/strk20/discovery/"));
    let (nonce, _) = rpc_step(session.advance(PrivacyReply::Http {
        id,
        status: 200,
        body: br#"{"block_ref":7000,"channels":[],"cursor":{"channel_discovery_complete":true,"total_n_channels":0},"subchannels":[]}"#.to_vec(),
        now_ms: NOW,
    }).unwrap(), |purpose| assert!(matches!(purpose, Strk20ProofPurpose::PoolNonce)));
    let Strk20ProofStep::Post {
        id,
        url,
        body,
        deadline_ms,
        purpose: Strk20ProofPurpose::Prove,
        ..
    } = session.advance(rpc(nonce, json!("0x2a"))).unwrap()
    else {
        panic!("expected a prove request");
    };
    assert_eq!(url, "https://wallet.nodes.starknet.org/api/strk20/prover");
    assert_eq!(deadline_ms, 1_030_000);
    let request: Value = serde_json::from_slice(&body).unwrap();
    let block = request["params"]["block_id"]["block_number"]
        .as_u64()
        .unwrap();
    let mut response = json!({
        "jsonrpc": "2.0", "id": request["id"],
        "result": {
            "l2_to_l1_messages": [{ "from_address": pool, "payload": ["0x5ca1ab1e", "0x0"], "to_address": "0x0" }],
            "proof": "cHJvb2Y="
        }
    });
    crate::strk20_support::bind_scripted_reply(&mut response, block);
    let Strk20ProofStep::Review { plan, pool_fee_fri } = session
        .advance(PrivacyReply::Http {
            id,
            body: response.to_string().into_bytes(),
            status: 200,
            now_ms: NOW,
        })
        .unwrap()
    else {
        panic!("expected a transfer plan");
    };
    assert!(matches!(
        session.advance(start()),
        Err(Strk20ProofError::Privacy {
            error: PrivacyError::PlanClosed
        })
    ));
    assert!(matches!(
        core.unlock_strk20_pending_write(account.clone()),
        Err(Strk20ProofError::Maturity {
            error: Strk20MaturityError::Unresolved
        })
    ));
    let calls = plan.reviewed_calls();
    assert_eq!(
        calls
            .iter()
            .map(|call| call.entrypoint.as_str())
            .collect::<Vec<_>>(),
        ["approve", "apply_actions"]
    );
    // The review carries the `Fee` read (0x2a) that the approve above was built from.
    assert_eq!(pool_fee_fri, "42");
    let transcript = &crate::strk20_invoke_parity::of_kind("rpc")[1];
    let advance_reads = |mut step: SendStep, phase: &str| {
        while let SendStep::Rpc {
            id,
            ref body,
            is_write: false,
            ..
        } = step
        {
            let method = serde_json::from_str::<Value>(body).unwrap()["method"].clone();
            let response = &transcript[phase]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["body"]["method"] == method)
                .unwrap()["reply"];
            step = plan
                .advance(crate::strk20_invoke_parity::reply(id, response))
                .unwrap();
        }
        step
    };
    let review = advance_reads(plan.advance(StepReply::Start).unwrap(), "review");
    assert!(matches!(review, SendStep::Review));
    assert_eq!(plan.signatures_made(), 0);
    let write = advance_reads(plan.advance(StepReply::Confirm).unwrap(), "submit");
    let SendStep::Rpc {
        id,
        body,
        is_write: true,
        ..
    } = write
    else {
        panic!("expected a signed invoke");
    };
    assert!(body.contains("starknet_addInvokeTransaction"));
    assert_eq!(plan.signatures_made(), 1);
    use starknet_wallet_core::send::maturity_store::MATURITY_FILE;
    let journal = std::fs::read_to_string(dir.path().join(MATURITY_FILE)).unwrap();
    assert!(journal.contains("submitting"));
    let _ = plan
        .advance(StepReply::TransportFailure { id, now_ms: NOW })
        .unwrap();
    assert!(core.unlock_strk20_pending_write(account).unwrap());
}

#[test]
fn rejects_duplicate_registration_and_releases_the_scope_on_refusal() {
    let (_dir, core) = wallet();
    let account = account_id(&core, NetworkId::Mainnet);
    let session = core
        .clone()
        .prepare_strk20_registration(account.clone())
        .unwrap();
    let (own_key, _) = bramble_core::testing::strk20_viewing_public_key(
        PHRASE,
        starknet_wallet_core::accounts::Ladder::Account,
        0,
        NetworkId::Mainnet,
    )
    .unwrap();
    let (registration, _) = registration_read(&session);
    assert!(matches!(
        session.advance(rpc(registration, json!([own_key]))),
        Err(Strk20ProofError::AlreadyRegistered)
    ));
    assert!(!core.unlock_strk20_pending_write(account.clone()).unwrap());

    // Another wallet's key is not "already active": it is the final other-wallet refusal.
    let session = core
        .clone()
        .prepare_strk20_registration(account.clone())
        .unwrap();
    let (registration, _) = registration_read(&session);
    let refusal = session
        .advance(rpc(registration, json!(["0x1"])))
        .err()
        .expect("refused");
    assert_eq!(
        refusal.to_string(),
        "Another wallet set up privacy for this account. Use that wallet to shield or unshield."
    );
    assert!(matches!(refusal, Strk20ProofError::OtherWallet));
    assert!(!core.unlock_strk20_pending_write(account.clone()).unwrap());

    // An unreadable key, or none in time, is the extension's retryable `unchecked`.
    for reply in [Some(json!([])), None] {
        let session = core
            .clone()
            .prepare_strk20_registration(account.clone())
            .unwrap();
        let (registration, _) = registration_read(&session);
        let refusal = match reply {
            Some(result) => session.advance(rpc(registration, result)),
            None => session.advance(PrivacyReply::TransportFailure {
                id: registration,
                now_ms: NOW,
            }),
        }
        .err()
        .expect("refused");
        assert_eq!(
            refusal.to_string(),
            "Couldn't check this account's privacy setup. Try again."
        );
        assert!(matches!(refusal, Strk20ProofError::RegistrationUnchecked));
        assert!(!core.unlock_strk20_pending_write(account.clone()).unwrap());
    }
}

#[test]
fn wrong_chain_out_of_order_and_relocked_sessions_never_reach_the_prover() {
    let (_dir, core) = wallet();
    let account = account_id(&core, NetworkId::Mainnet);
    let session = core
        .clone()
        .prepare_strk20_registration(account.clone())
        .unwrap();
    let (chain, _) = rpc_step(session.advance(start()).unwrap(), |_| {});
    assert!(matches!(
        session.advance(rpc(chain, json!("0x534e5f5345504f4c4941"))),
        Err(Strk20ProofError::WrongChain)
    ));

    let session = core
        .clone()
        .prepare_strk20_registration(account.clone())
        .unwrap();
    assert!(matches!(
        session.advance(rpc(chain, json!(MAINNET_CHAIN))),
        Err(Strk20ProofError::Privacy {
            error: PrivacyError::OutOfOrder
        })
    ));

    let session = core
        .clone()
        .prepare_strk20_registration(account.clone())
        .unwrap();
    let (chain, _) = rpc_step(session.advance(start()).unwrap(), |_| {});
    core.lock();
    core.unlock(PASSWORD.into()).unwrap();
    assert!(matches!(
        session.advance(rpc(chain, json!(MAINNET_CHAIN))),
        Err(Strk20ProofError::Privacy {
            error: PrivacyError::Locked
        })
    ));

    let again = core
        .clone()
        .prepare_strk20_registration(account.clone())
        .unwrap();
    again.cancel();
    assert!(!core.unlock_strk20_pending_write(account).unwrap());
}

#[test]
fn unlock_anyway_sets_an_unreadable_journal_aside_after_the_claim_is_cancelled() {
    use starknet_wallet_core::send::maturity_store::{MATURITY_FILE, UNREADABLE_FILE};

    let (dir, core) = wallet();
    let account = account_id(&core, NetworkId::Mainnet);
    let session = core
        .clone()
        .prepare_strk20_registration(account.clone())
        .unwrap();
    std::fs::write(dir.path().join(MATURITY_FILE), b"unreadable").unwrap();
    assert!(matches!(
        core.unlock_strk20_pending_write(account.clone()),
        Err(Strk20ProofError::Maturity {
            error: Strk20MaturityError::Unresolved
        })
    ));
    session.cancel();
    assert!(core.unlock_strk20_pending_write(account.clone()).unwrap());
    assert_eq!(
        std::fs::read(dir.path().join(UNREADABLE_FILE)).unwrap(),
        b"unreadable"
    );
    assert!(!core.unlock_strk20_pending_write(account).unwrap());
}
