//! The mobile shield gate, proof handoff, and reviewed submission.
#![cfg(feature = "testing")]

use std::sync::Arc;

use bramble_core::{
    NetworkId, PrivacyReply, SendStep, StepReply, Strk20ProofError, Strk20ProofPurpose,
    Strk20ProofSession, Strk20ProofStep, Strk20ShieldPlan, Strk20ShieldStep, WalletCore,
};
use serde_json::{json, Value};
use starknet_wallet_core::send::maturity_store::MATURITY_FILE;
use starknet_wallet_core::{compute_channel_key, Felt, SecretFelt};

use crate::wallet_privacy_support::{account_id, only_row, wallet, MAINNET_CHAIN, NOW, PHRASE};

const STRK: &str = "0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
const OTHER: &str = "0x123";
const OTHER_KEY: &str = "0x456";
const BALANCE: &str = "0xffffffffffffffffffffffffffffffff";

fn own_key() -> String {
    bramble_core::testing::strk20_viewing_public_key(
        PHRASE,
        starknet_wallet_core::accounts::Ladder::Account,
        0,
        NetworkId::Mainnet,
    )
    .unwrap()
    .0
}

fn open(core: &Arc<WalletCore>, recipient: Option<&str>) -> Arc<Strk20ProofSession> {
    core.clone()
        .prepare_strk20_shield(
            account_id(core, NetworkId::Mainnet),
            STRK.into(),
            "0.000000000000000005".into(),
            recipient.map(str::to_owned),
        )
        .unwrap()
}

fn rpc(id: u64, value: Value) -> PrivacyReply {
    PrivacyReply::Rpc {
        id,
        body: envelope(id, value),
        now_ms: NOW,
    }
}

fn envelope(id: u64, value: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "result": value }).to_string()
}

fn begin(session: &Strk20ProofSession) -> Strk20ProofStep {
    let Strk20ProofStep::Rpc {
        id,
        purpose: Strk20ProofPurpose::ChainId,
        ..
    } = session
        .advance(PrivacyReply::Start { now_ms: NOW })
        .unwrap()
    else {
        panic!("expected chain ID read");
    };
    session.advance(rpc(id, json!(MAINNET_CHAIN))).unwrap()
}

fn checks(
    session: &Strk20ProofSession,
    mut step: Strk20ProofStep,
    key: &str,
    recipient_key: Option<&str>,
    balance: &str,
) -> Result<Strk20ProofStep, Strk20ProofError> {
    let mut keys = std::iter::once(key).chain(recipient_key);
    loop {
        if let Strk20ProofStep::Post {
            id,
            purpose: Strk20ProofPurpose::SponsorQuote,
            ..
        } = step
        {
            step = session.advance(PrivacyReply::TransportFailure { id, now_ms: NOW })?;
            continue;
        }
        let Strk20ProofStep::Rpc { id, purpose, .. } = &step else {
            return Ok(step);
        };
        let reply = match purpose {
            Strk20ProofPurpose::ShieldDeployment => json!("0x321"),
            Strk20ProofPurpose::Registration => json!([keys.next().unwrap()]),
            Strk20ProofPurpose::PoolFee => json!(["0x2a"]),
            Strk20ProofPurpose::ShieldBalance => json!([balance, "0x0"]),
            _ => return Ok(step),
        };
        step = session.advance(rpc(*id, reply))?;
    }
}

fn readiness(session: &Strk20ProofSession, step: Strk20ProofStep, first: bool) -> Strk20ProofStep {
    let Strk20ProofStep::Rpc {
        id,
        purpose: Strk20ProofPurpose::Maturity,
        ..
    } = step
    else {
        panic!("expected maturity read");
    };
    let mut step = session.advance(rpc(id, json!(7010))).unwrap();
    if first {
        let Strk20ProofStep::Rpc {
            id,
            body,
            purpose: Strk20ProofPurpose::Readiness,
            ..
        } = step
        else {
            panic!("expected historical deployment read");
        };
        assert!(body.contains("starknet_getClassHashAt"));
        assert!(body.contains("7000"));
        step = session.advance(rpc(id, json!("0x321"))).unwrap();
    }
    let Strk20ProofStep::Rpc {
        id,
        body,
        purpose: Strk20ProofPurpose::Readiness,
        ..
    } = step
    else {
        panic!("expected historical balance read");
    };
    assert!(body.contains("starknet_call"));
    assert!(body.contains("7000"));
    session.advance(rpc(id, json!(["0x05", "0x0"]))).unwrap()
}

fn outgoing(
    session: &Strk20ProofSession,
    step: Strk20ProofStep,
    channels: Value,
) -> Result<Strk20ProofStep, Strk20ProofError> {
    let Strk20ProofStep::Post {
        id,
        purpose: Strk20ProofPurpose::OutgoingState,
        ..
    } = step
    else {
        panic!("expected outgoing discovery");
    };
    let created = channels
        .as_array()
        .unwrap()
        .iter()
        .filter(|channel| channel["precomputed"] != true)
        .count();
    session.advance(PrivacyReply::Http {
        id,
        status: 200,
        body: json!({
            "block_ref": 7000, "channels": channels,
            "cursor": {"channel_discovery_complete": true, "total_n_channels": created},
            "subchannels": [],
        })
        .to_string()
        .into_bytes(),
        now_ms: NOW,
    })
}

fn finish_proof(session: &Strk20ProofSession, step: Strk20ProofStep) -> Arc<Strk20ShieldPlan> {
    let Strk20ProofStep::ShieldReview { plan } =
        answer_prover(session, step, json!(["0x5ca1ab1e", "0x0"]))
    else {
        panic!("expected a shield review");
    };
    plan
}

fn answer_prover(
    session: &Strk20ProofSession,
    step: Strk20ProofStep,
    output: Value,
) -> Strk20ProofStep {
    let Strk20ProofStep::Rpc {
        id,
        purpose: Strk20ProofPurpose::PoolNonce,
        body,
        ..
    } = step
    else {
        panic!("expected pool nonce read");
    };
    let nonce: Value = serde_json::from_str(&body).unwrap();
    let pool = &nonce["params"]["contract_address"];
    let Strk20ProofStep::Post {
        id,
        body,
        purpose: Strk20ProofPurpose::Prove,
        ..
    } = session.advance(rpc(id, json!("0x2a"))).unwrap()
    else {
        panic!("expected a prove request");
    };
    let request: Value = serde_json::from_slice(&body).unwrap();
    let block = request["params"]["block_id"]["block_number"]
        .as_u64()
        .unwrap();
    let mut response = json!({
        "jsonrpc": "2.0", "id": request["id"],
        "result": {
            "l2_to_l1_messages": [{ "from_address": pool, "payload": output, "to_address": "0x0" }],
            "proof": "cHJvb2Y="
        }
    });
    crate::strk20_support::bind_scripted_reply(&mut response, block);
    session
        .advance(PrivacyReply::Http {
            id,
            body: response.to_string().into_bytes(),
            status: 200,
            now_ms: NOW,
        })
        .unwrap()
}

fn drive_send(plan: &Strk20ShieldPlan, mut step: Strk20ShieldStep, phase: &str) -> SendStep {
    let transcript = &crate::strk20_invoke_parity::of_kind("rpc")[1][phase];
    loop {
        let Strk20ShieldStep::Send { step: send } = step else {
            panic!("expected a send step");
        };
        let SendStep::Rpc {
            id,
            ref body,
            is_write: false,
            ..
        } = send
        else {
            return send;
        };
        let method = serde_json::from_str::<Value>(body).unwrap()["method"].clone();
        let row = transcript
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["body"]["method"] == method)
            .unwrap();
        step = plan
            .advance(crate::strk20_invoke_parity::reply(id, &row["reply"]))
            .unwrap();
    }
}

fn confirm_checks(
    plan: &Strk20ShieldPlan,
    key: &str,
    fee: &str,
    balance: &str,
) -> Result<Strk20ShieldStep, Strk20ProofError> {
    let mut step = plan.advance(StepReply::Confirm)?;
    assert!(!plan.current_review().unwrap().transaction.can_confirm);
    loop {
        let Strk20ShieldStep::Check { id, purpose, .. } = step else {
            return Ok(step);
        };
        let reply = match purpose {
            Strk20ProofPurpose::ShieldDeployment => json!("0x321"),
            Strk20ProofPurpose::Registration => json!([key]),
            Strk20ProofPurpose::PoolFee => json!([fee]),
            Strk20ProofPurpose::ShieldBalance => json!([balance, "0x0"]),
            _ => panic!("unexpected confirmation step"),
        };
        step = plan.advance(StepReply::Rpc {
            id,
            body: envelope(id, reply),
            now_ms: NOW,
            status: None,
            url: None,
        })?;
    }
}

fn first_shield_review(core: &Arc<WalletCore>, balance: &str) -> Arc<Strk20ShieldPlan> {
    let session = open(core, None);
    let step = checks(&session, begin(&session), "0x0", None, balance).unwrap();
    let step = readiness(&session, step, true);
    let step = checks(&session, step, "0x0", None, balance).unwrap();
    let plan = finish_proof(&session, outgoing(&session, step, json!([])).unwrap());
    assert!(matches!(
        drive_send(&plan, plan.advance(StepReply::Start).unwrap(), "review"),
        SendStep::Review
    ));
    plan
}

#[test]
fn first_self_shield_combines_strk_approval_and_journals_the_write() {
    let (dir, core) = wallet();
    let plan = first_shield_review(&core, BALANCE);
    let review = plan.current_review().unwrap();
    assert!(review.to_self && review.activates && review.transaction.can_confirm);
    assert_eq!(review.amount, "0.000000000000000005");
    assert_eq!(review.pool_fee_fri, "42");
    let SendStep::Rpc {
        id,
        body,
        is_write: true,
        ..
    } = drive_send(
        &plan,
        confirm_checks(&plan, "0x0", "0x2a", BALANCE).unwrap(),
        "submit",
    )
    else {
        panic!("expected a signed shield");
    };
    let accepted = crate::strk20_invoke_parity::of_kind("rpc")[1]["submit"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["body"]["method"] == "starknet_addInvokeTransaction")
        .unwrap()["reply"]
        .clone();
    plan.advance(crate::strk20_invoke_parity::reply(id, &accepted))
        .unwrap();
    let summary = "Activate private balances and shield 0.000000000000000005 STRK".into();
    let (amount, token) = (Some("0.000000000000000005".into()), Some("STRK".into()));
    let account = account_id(&core, NetworkId::Mainnet);
    assert_eq!(only_row(&core, account), (summary, amount, token, None));
    let write: Value = serde_json::from_str(&body).unwrap();
    let calldata = write["params"]["invoke_transaction"]["calldata"]
        .as_array()
        .unwrap();
    let values: Vec<Felt> = calldata
        .iter()
        .map(|value| Felt::from_hex(value.as_str().unwrap()).unwrap())
        .collect();
    assert_eq!(values[0], Felt::TWO);
    assert_eq!(values[1], Felt::from_hex(STRK).unwrap());
    assert_eq!(values[2], starknet_wallet_core::selector("approve"));
    assert_eq!(values[5], Felt::from(47_u64));
    assert_eq!(values[6], Felt::ZERO);
    assert!(std::fs::read_to_string(dir.path().join(MATURITY_FILE))
        .unwrap()
        .contains("submitting"));
}

#[test]
fn first_shield_fails_closed_if_registration_changes_before_proof_or_confirmation() {
    let (dir, core) = wallet();
    let session = open(&core, None);
    let step = checks(&session, begin(&session), "0x0", None, BALANCE).unwrap();
    let step = readiness(&session, step, true);
    assert!(matches!(
        checks(&session, step, &own_key(), None, BALANCE),
        Err(Strk20ProofError::ShieldChanged)
    ));

    let plan = first_shield_review(&core, BALANCE);
    assert!(matches!(
        confirm_checks(&plan, &own_key(), "0x2a", BALANCE),
        Err(Strk20ProofError::ShieldChanged)
    ));
    assert!(!plan.current_review().unwrap().transaction.can_confirm);
    assert!(plan.interrupted_failure().is_none());
    assert!(!dir.path().join(MATURITY_FILE).exists());
    let _next = open(&core, None);
}

#[test]
fn confirmation_refuses_a_disabled_review_or_changed_fee_and_balance() {
    let (dir, core) = wallet();
    // Exactly enough for the deposit and pool fee leaves nothing for the network fee.
    let disabled = first_shield_review(&core, "0x2f");
    assert!(!disabled.current_review().unwrap().transaction.can_confirm);
    assert!(matches!(
        disabled.advance(StepReply::Confirm),
        Err(Strk20ProofError::Privacy {
            error: bramble_core::PrivacyError::OutOfOrder
        })
    ));

    let plan = first_shield_review(&core, BALANCE);
    assert!(matches!(
        confirm_checks(&plan, "0x0", "0x2b", BALANCE),
        Err(Strk20ProofError::ShieldChanged)
    ));
    let plan = first_shield_review(&core, BALANCE);
    assert!(matches!(
        confirm_checks(&plan, "0x0", "0x2a", "0x2f"),
        Err(Strk20ProofError::InsufficientShieldBalance)
    ));
    assert!(plan.interrupted_failure().is_none());
    assert!(!dir.path().join(MATURITY_FILE).exists());
}

fn precomputed(recipient: &str, key: &str) -> Value {
    json!([{
        "recipient_addr": recipient, "recipient_public_key": key,
        "channel_key":"0x1", "precomputed": true,
    }])
}

fn created_self_channel(address: &str, public_key: &str) -> Value {
    let (_, pool) = bramble_core::testing::strk20_viewing_public_key(
        PHRASE,
        starknet_wallet_core::accounts::Ladder::Account,
        0,
        NetworkId::Mainnet,
    )
    .unwrap();
    let viewing_key =
        bramble_core::testing::strk20_viewing_key(PHRASE, 0, MAINNET_CHAIN, &pool).unwrap();
    let viewing_key = SecretFelt::new(Felt::from_hex(&viewing_key).unwrap());
    let account = Felt::from_hex(address).unwrap();
    let channel = compute_channel_key(
        &account,
        &viewing_key,
        &account,
        &Felt::from_hex(public_key).unwrap(),
    );
    json!([{
        "recipient_addr": address, "recipient_public_key": public_key,
        "channel_key": channel.expose_secret_hex().as_str(),
    }])
}

#[test]
fn registered_recipients_use_the_chain_key_and_a_deposit_only() {
    for recipient in [None, Some(OTHER)] {
        let (_dir, core) = wallet();
        let account = account_id(&core, NetworkId::Mainnet);
        let address = account.split_once(':').unwrap().1;
        let own = own_key();
        let other_key = recipient.map(|_| OTHER_KEY);
        let session = open(&core, recipient);
        let step = checks(&session, begin(&session), &own, other_key, BALANCE).unwrap();
        let step = readiness(&session, step, false);
        let step = checks(&session, step, &own, other_key, BALANCE).unwrap();
        let mut channels = created_self_channel(address, &own);
        if let Some(recipient) = recipient {
            channels.as_array_mut().unwrap().extend(
                precomputed(recipient, OTHER_KEY)
                    .as_array()
                    .unwrap()
                    .iter()
                    .cloned(),
            );
        }
        let plan = finish_proof(&session, outgoing(&session, step, channels).unwrap());
        assert!(matches!(
            drive_send(&plan, plan.advance(StepReply::Start).unwrap(), "review"),
            SendStep::Review
        ));
        let review = plan.current_review().unwrap();
        assert!(!review.activates);
        assert_eq!(review.to_self, recipient.is_none());
    }
}

#[test]
fn shield_refuses_an_unregistered_recipient_a_discovery_key_mismatch_and_insufficient_funds() {
    let (_dir, core) = wallet();
    let session = open(&core, Some(OTHER));
    assert!(matches!(
        checks(&session, begin(&session), "0x0", Some(OTHER_KEY), BALANCE),
        Err(Strk20ProofError::ShieldSenderUnregistered)
    ));
    let session = open(&core, Some(OTHER));
    assert!(matches!(
        checks(&session, begin(&session), &own_key(), Some("0x0"), BALANCE),
        Err(Strk20ProofError::ShieldRecipientUnregistered)
    ));

    let session = open(&core, None);
    assert!(matches!(
        checks(&session, begin(&session), "0x0", None, "0x2e"),
        Err(Strk20ProofError::InsufficientShieldBalance)
    ));

    let own = own_key();
    let session = open(&core, Some(OTHER));
    let step = checks(&session, begin(&session), &own, Some(OTHER_KEY), BALANCE).unwrap();
    let step = readiness(&session, step, false);
    let step = checks(&session, step, &own, Some(OTHER_KEY), BALANCE).unwrap();
    assert!(matches!(
        outgoing(&session, step, precomputed(OTHER, "0x789")),
        Err(Strk20ProofError::Refused)
    ));
}

mod capability;
mod sponsored;
