use super::*;

#[test]
fn sponsored_shield_wire_matches_the_extensions_snip9_transcripts() {
    use starknet_wallet_core::gasless::sponsored_shield;
    use starknet_wallet_core::send::{calls::Call, proof_invoke::Proof};

    let rpc_id = "bramble-strk20";
    let parse = |text: &str| Felt::from_hex(text).unwrap();
    let felt = |value: &Value| parse(value.as_str().unwrap());
    let felts = |value: &Value| {
        value
            .as_array()
            .unwrap()
            .iter()
            .map(felt)
            .collect::<Vec<_>>()
    };
    let call = |value: &Value| Call {
        contract_address: felt(&value["contractAddress"]),
        entrypoint: value["entrypoint"].as_str().unwrap().into(),
        calldata: felts(&value["calldata"]),
    };

    for line in include_str!("../fixtures/extension-strk20-sponsored-shield.jsonl").lines() {
        let row: Value = serde_json::from_str(line).unwrap();
        let account = felt(&row["accountAddress"]);
        let pool = felt(&row["poolAddress"]);
        let approve = call(&row["approveCalls"][0]);
        let now = row["nowSeconds"].as_u64().unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&sponsored_shield::quote_body(
                rpc_id, account, pool, &approve
            ))
            .unwrap(),
            row["quoteRequest"],
        );
        let response = row["quoteReply"].to_string();
        let quote = sponsored_shield::judge_quote(
            rpc_id,
            200,
            response.as_bytes(),
            account,
            NetworkId::Mainnet,
            &approve,
        )
        .unwrap();
        assert!(quote.live(now, 30));
        assert_eq!(quote.message_hash, felt(&row["messageHash"]));
        assert_eq!(quote.estimated_network_fee, Some(parse("0x10")));
        assert!(!quote.live(quote.execute_before - 9, 10));

        let proof = Proof {
            data: row["proof"]["data"].as_str().unwrap().into(),
            output: felts(&row["proof"]["output"]),
            proof_facts: felts(&row["proof"]["proof_facts"]),
        };
        let sent = sponsored_shield::execute_body(
            rpc_id,
            account,
            &quote,
            &felts(&row["signature"]),
            &call(&row["call"]),
            &proof,
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&sent).unwrap(),
            row["executeRequest"]
        );
        let reply = row["executeReply"].to_string();
        assert_eq!(
            sponsored_shield::judge_execute(rpc_id, 200, reply.as_bytes()),
            Some(parse("0x777"))
        );

        let mut injected_fee = row["quoteReply"].clone();
        injected_fee["result"]["fee_action"] = Value::Null;
        assert!(sponsored_shield::judge_quote(
            rpc_id,
            200,
            injected_fee.to_string().as_bytes(),
            account,
            NetworkId::Mainnet,
            &approve,
        )
        .is_none());
        let mut changed = approve;
        changed.calldata[1] += Felt::ONE;
        assert!(sponsored_shield::judge_quote(
            rpc_id,
            200,
            response.as_bytes(),
            account,
            NetworkId::Mainnet,
            &changed,
        )
        .is_none());
    }
}

use bramble_core::{
    Strk20SponsoredShieldPlan, Strk20SponsoredShieldReply as Reply,
    Strk20SponsoredShieldStep as Step,
};

fn plan(core: &Arc<WalletCore>) -> Arc<Strk20SponsoredShieldPlan> {
    let session = open(core, None);
    let step = begin(&session);
    let Strk20ProofStep::Rpc { id, .. } = step else {
        panic!("deployment read");
    };
    let Strk20ProofStep::Rpc { id, .. } = session.advance(rpc(id, json!("0x321"))).unwrap() else {
        panic!("registration read");
    };
    let Strk20ProofStep::Post {
        id,
        body,
        purpose: Strk20ProofPurpose::SponsorQuote,
        ..
    } = session.advance(rpc(id, json!(["0x0"]))).unwrap()
    else {
        panic!("sponsor quote");
    };
    let request: Value = serde_json::from_slice(&body).unwrap();
    let tx = &request["params"]["transaction"];
    let account = &tx["invoke"]["user_address"];
    let call = &tx["invoke"]["calls"][0];
    let mut fixture: Value = serde_json::from_str(
        include_str!("../fixtures/extension-strk20-sponsored-shield.jsonl")
            .lines()
            .nth(1)
            .unwrap(),
    )
    .unwrap();
    let response = &mut fixture["quoteReply"];
    response["result"]["typed_data"]["message"]["Calls"][0] = json!({
        "To": call["to"], "Selector": call["selector"], "Calldata": call["calldata"],
    });
    let step = session
        .answer_sponsor_quote(
            PrivacyReply::Http {
                id,
                now_ms: NOW,
                status: 200,
                body: response.to_string().into_bytes(),
            },
            100_000,
        )
        .unwrap();

    // Only the five base units of the deposit are available. Fees are paid by the sponsor.
    let step = checks(&session, step, "0x0", None, "0x5").unwrap();
    let step = readiness(&session, step, true);
    let step = checks(&session, step, "0x0", None, "0x5").unwrap();
    let step = outgoing(&session, step, json!([])).unwrap();
    let output = json!([
        "0x5ca1ab1e",
        "0x4",
        "0x0",
        "0x8",
        "0x1",
        "0x1",
        "0x2",
        account,
        STRK,
        "0x5",
        "0x4",
        account,
        own_key(),
        "0x0",
        "0x0",
        "0x0",
        "0x6",
        account,
        STRK,
        "0x5"
    ]);
    let Strk20ProofStep::SponsoredShieldReview { plan } = answer_prover(&session, step, output)
    else {
        panic!("expected sponsored review");
    };
    plan
}

#[test]
fn sponsored_first_shield_emits_one_write_and_keeps_the_claim_after_a_lost_reply() {
    let (dir, core) = wallet();
    let plan = plan(&core);
    let review = plan.review();
    assert!(review.activates);
    assert_eq!(review.pool_fee_fri, "42");
    assert_eq!(review.sponsor, "Starknet Foundation");
    let mut step = plan.advance(Reply::Confirm).unwrap();
    loop {
        let Step::Check {
            step: Strk20ProofStep::Rpc { id, purpose, .. },
        } = step
        else {
            break;
        };
        let result = match purpose {
            Strk20ProofPurpose::ShieldDeployment => json!("0x321"),
            Strk20ProofPurpose::Registration => json!(["0x0"]),
            Strk20ProofPurpose::PoolFee => json!(["0x2a"]),
            Strk20ProofPurpose::ShieldBalance => json!(["0x5", "0x0"]),
            Strk20ProofPurpose::ProofValidity => json!(["0x64"]),
            Strk20ProofPurpose::BlockNumber => json!(7010),
            _ => panic!("unexpected RPC"),
        };
        step = plan
            .advance(Reply::Rpc {
                id,
                body: envelope(id, result),
            })
            .unwrap();
    }
    let Step::Execute { id, body, .. } = step else {
        panic!("expected relay execute");
    };
    assert!(dir.path().join(MATURITY_FILE).exists());
    let request: Value = serde_json::from_slice(&body).unwrap();
    let tx = &request["params"]["transaction"];
    let approvals = tx["invoke"]["typed_data"]["message"]["Calls"]
        .as_array()
        .unwrap();
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0]["Calldata"][1], "0x5");
    assert_eq!(tx["invoke"]["signature"].as_array().unwrap().len(), 2);
    assert!(matches!(
        plan.advance(Reply::TransportFailure { id }).unwrap(),
        Step::OutcomeUnknown
    ));
    assert!(plan.advance(Reply::Confirm).is_err());
    let row = std::fs::read_to_string(dir.path().join(MATURITY_FILE)).unwrap();
    assert!(row.contains("submitting") && row.contains("0x8"));
}

#[test]
fn sponsored_confirmation_refuses_registration_race_without_handing_off_a_write() {
    let (dir, core) = wallet();
    let plan = plan(&core);
    let Step::Check {
        step: Strk20ProofStep::Rpc { id, .. },
    } = plan.advance(Reply::Confirm).unwrap()
    else {
        panic!("expected deployment read");
    };
    let Step::Check {
        step: Strk20ProofStep::Rpc { id, .. },
    } = plan
        .advance(Reply::Rpc {
            id,
            body: envelope(id, json!("0x321")),
        })
        .unwrap()
    else {
        panic!("expected registration read");
    };
    assert!(matches!(
        plan.advance(Reply::Rpc {
            id,
            body: envelope(id, json!([own_key()]))
        }),
        Err(Strk20ProofError::ShieldChanged)
    ));
    assert!(!dir.path().join(MATURITY_FILE).exists());
}

#[test]
fn authorization_expiry_closes_the_review_without_falling_back() {
    let clock = crate::common::FakeClock::new();
    let (dir, core) = crate::wallet_privacy_support::wallet_with_clock(clock.clone());
    let plan = plan(&core);
    let expires_at = plan.review().authorization_expires_at;
    clock.advance((expires_at - 100) * 1_000);
    assert!(matches!(
        plan.advance(Reply::Confirm),
        Err(Strk20ProofError::SponsoredShieldExpired)
    ));
    assert!(plan.advance(Reply::Confirm).is_err());
    assert!(!dir.path().join(MATURITY_FILE).exists());
}
