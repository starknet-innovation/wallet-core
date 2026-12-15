use super::*;

#[test]
fn multisig_registration_callset_collects_two_signers_after_restart() {
    use crate::{PrivacyReply, Strk20ProofStep};
    let pair = Pair::new();
    let [sender, recipient] = &pair.wallets;
    let account = &pair.record.id;
    sender
        .create_multisig_strk20_key(account.clone(), pair.read_for(sender))
        .unwrap();
    pair.share();
    let session = sender
        .clone()
        .prepare_multisig_strk20_registration(account.clone(), pair.read_for(sender))
        .unwrap();
    let review = hold(&session);
    assert!(review.prepared_here);
    assert_eq!((review.signed, review.threshold), (0, 2));
    // Even with the finished handle alive, a fresh preparation can take the scope.
    sender
        .clone()
        .prepare_multisig_strk20_registration(account.clone(), pair.read_for(sender))
        .unwrap()
        .cancel();

    let restarted = new_core(&pair.dirs[0]);
    restarted.unlock(PASSWORD.into()).unwrap();
    let signer = restarted
        .account_records(NetworkId::Mainnet)
        .unwrap()
        .remove(0);
    let id = &review.id;
    let signed = restarted
        .sign_multisig_strk20_callset(id.clone(), signer.id.clone(), pair.read_for(&restarted))
        .unwrap();
    assert_eq!(signed.signed, 1);
    let shared = restarted
        .share_multisig_strk20_callset(id.clone(), pair.read_for(&restarted), NOW)
        .unwrap();
    let wrap: Value = serde_json::from_str(&shared.events()[0]).unwrap();
    assert_eq!(
        pair.import(&wrap, &pair.guids).received,
        0,
        "key is missing"
    );
    assert_eq!(
        pair.sync(1, &[&wrap, &pair.share(), &wrap], &pair.guids)
            .received,
        2
    );
    // A stored round that no longer validates gives way to the next copy instead of
    // holding that wrap open until the lookback drops it.
    let file = pair.dirs[1].path().join(crate::privacy::callsets::FILE);
    let mut stored: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    stored["rows"][0]["authorization"]["fragments"][0]["s"] = json!("0x1");
    std::fs::write(&file, stored.to_string()).unwrap();
    let again = restarted
        .share_multisig_strk20_callset(id.clone(), pair.read_for(&restarted), NOW)
        .unwrap();
    let again: Value = serde_json::from_str(&again.events()[0]).unwrap();
    assert_eq!(pair.import(&again, &pair.guids).received, 1);

    let signer = recipient
        .account_records(NetworkId::Mainnet)
        .unwrap()
        .remove(0);
    let changed = recipient
        .clone()
        .multisig_strk20_authority_read(account.clone())
        .unwrap();
    finish_authority(&changed, NetworkId::Mainnet, 1, &pair.guids);
    assert!(recipient
        .sign_multisig_strk20_callset(id.clone(), signer.id.clone(), changed)
        .is_err());

    let review = recipient
        .sign_multisig_strk20_callset(id.clone(), signer.id.clone(), pair.read_for(recipient))
        .unwrap();
    assert_eq!((review.signed, review.threshold), (2, 2));
    assert!(!review.prepared_here);
    let reply = recipient
        .share_multisig_strk20_callset(id.clone(), pair.read_for(recipient), NOW)
        .unwrap();
    let reply: Value = serde_json::from_str(&reply.events()[0]).unwrap();
    assert_eq!(pair.sync(0, &[&reply, &reply], &pair.guids).received, 1);

    let cards = restarted
        .multisig_strk20_callsets(account.clone(), pair.read_for(&restarted))
        .unwrap();
    assert_eq!(cards.len(), 1);
    assert_eq!((cards[0].signed, cards[0].threshold), (2, 2));
    assert!(cards[0].prepared_here);

    use crate::Strk20ProofError;
    let open = || {
        restarted
            .clone()
            .resume_multisig_strk20_callset(id.clone(), pair.read_for(&restarted))
            .unwrap()
    };
    let session = open();
    assert!(restarted
        .clone()
        .resume_multisig_strk20_callset(id.clone(), pair.read_for(&restarted))
        .is_err());
    // `droppedAsStale`: a stale hold is dropped, its authorization kept, and the round can be
    // prepared again. Each case starts from the same held row.
    let journal = pair.dirs[0].path().join(crate::privacy::callsets::FILE);
    let held = std::fs::read(&journal).unwrap();
    let dropped = || {
        assert!(restarted
            .clone()
            .resume_multisig_strk20_callset(id.clone(), pair.read_for(&restarted))
            .is_err());
        let card = restarted
            .multisig_strk20_callsets(account.clone(), pair.read_for(&restarted))
            .unwrap()
            .into_iter()
            .find(|card| card.id == *id)
            .unwrap();
        assert_eq!((card.signed, card.prepared_here), (2, false));
        std::fs::write(&journal, &held).unwrap();
    };
    let changed = advance_to_prove(&session, "0x2b", 7040, "0x100");
    assert!(matches!(changed, Err(Strk20ProofError::HeldProofExpired)));
    dropped();

    let expired = advance_to_prove(&open(), "0x2a", 7040, "0x1");
    assert!(matches!(expired, Err(Strk20ProofError::HeldProofExpired)));
    let again = hold(
        &restarted
            .clone()
            .prepare_multisig_strk20_registration(account.clone(), pair.read_for(&restarted))
            .unwrap(),
    );
    assert!(again.prepared_here && again.id != *id);
    dropped();

    let signers = restarted
        .clone()
        .multisig_strk20_authority_read(account.clone())
        .unwrap();
    finish_authority(&signers, NetworkId::Mainnet, 1, &pair.guids);
    assert!(restarted
        .clone()
        .resume_multisig_strk20_callset(id.clone(), signers)
        .is_err());
    dropped();

    let unavailable_plan = open();
    let Strk20ProofStep::Post { id: post, .. } =
        advance_to_prove(&unavailable_plan, "0x2a", 7040, "0x100").unwrap()
    else {
        panic!("expected prover request");
    };
    assert!(unavailable_plan
        .advance(PrivacyReply::TransportFailure {
            id: post,
            now_ms: 0
        })
        .is_err());

    let proving = open();
    let Strk20ProofStep::Post { id: post, body, .. } =
        advance_to_prove(&proving, "0x2a", 7040, "0x100").unwrap()
    else {
        panic!("expected prover request");
    };
    let body = zeroize::Zeroizing::new(body);
    let request: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(request["params"]["block_id"]["block_number"], 7000);
    let record = restarted.multisig_record(account).unwrap();
    let route = crate::privacy::config::route_for(NetworkId::Mainnet).unwrap();
    let prefs = crate::TokenPreferences::new(None);
    let plan = restarted
        .clone()
        .prepare_multisig_privacy_read(account.clone(), pair.read_for(&restarted), prefs)
        .unwrap();
    let chain = felt::canonical(&NetworkId::Mainnet.chain_id());
    let key = plan.viewing_key(&chain, &route.pool_address).unwrap();
    let viewing_public_key = wallet_core::stark_public_key(&key).unwrap();
    let reply = proof_reply(
        request["id"].as_u64().unwrap(),
        &record.address,
        &viewing_public_key,
    );
    let Strk20ProofStep::CallSetProved {
        id: proved,
        proving_block,
    } = proving
        .advance(PrivacyReply::Http {
            id: post,
            status: 200,
            body: reply,
            now_ms: 0,
        })
        .unwrap()
    else {
        panic!("expected durable proof");
    };
    assert_eq!(proved, *id);
    assert_eq!(proving_block, 7000);

    // Reopen after a crash between the proof file and the index update.
    let mut staged: Value = serde_json::from_slice(&std::fs::read(&journal).unwrap()).unwrap();
    staged["rows"][0]["held"]["proved"] = json!(false);
    std::fs::write(journal, staged.to_string()).unwrap();
    let next_boot = new_core(&pair.dirs[0]);
    next_boot.unlock(PASSWORD.into()).unwrap();
    let recovered = next_boot
        .clone()
        .resume_multisig_strk20_callset(id.clone(), pair.read_for(&next_boot))
        .unwrap();
    assert!(
        matches!(recovered.advance(PrivacyReply::Start { now_ms: 0 }).unwrap(),
        Strk20ProofStep::CallSetProved { id: saved, proving_block: 7000 } if saved == *id)
    );
    assert!(
        next_boot
            .multisig_strk20_callsets(account.clone(), pair.read_for(&next_boot))
            .unwrap()[0]
            .proof_ready
    );
    account_approval(&pair, &next_boot, id);
}

pub(super) fn hold(session: &crate::Strk20CallSetPreparation) -> crate::Strk20CallSetReview {
    use crate::{PrivacyReply, Strk20ProofPurpose, Strk20ProofStep};
    let mut step = session.advance(PrivacyReply::Start { now_ms: 0 }).unwrap();
    loop {
        let reply = match step {
            Strk20ProofStep::Rpc { id, purpose, .. } => {
                let result = match purpose {
                    Strk20ProofPurpose::ChainId => json!(felt::canonical(&NetworkId::Mainnet.chain_id())),
                    Strk20ProofPurpose::Maturity => json!(7010),
                    Strk20ProofPurpose::Readiness => json!("0x123"),
                    Strk20ProofPurpose::Registration => json!(["0x0"]),
                    Strk20ProofPurpose::PoolNonce => json!("0x2a"),
                    _ => panic!("unexpected RPC request"),
                };
                PrivacyReply::Rpc { id, body: json!({"jsonrpc":"2.0","id":id,"result":result}).to_string(), now_ms: 0 }
            }
            Strk20ProofStep::Post { id, purpose: Strk20ProofPurpose::OutgoingState, .. } => {
                PrivacyReply::Http {
                    id,
                    status: 200,
                    body: br#"{"block_ref":7000,"channels":[],"cursor":{"channel_discovery_complete":true,"total_n_channels":0},"subchannels":[]}"#.to_vec(),
                    now_ms: 0,
                }
            }
            Strk20ProofStep::Held { review } => return review,
            _ => panic!("unexpected preparation step"),
        };
        step = session.advance(reply).unwrap();
    }
}

fn advance_to_prove(
    session: &crate::Strk20CallSetPreparation,
    nonce: &str,
    block: u64,
    validity: &str,
) -> Result<crate::Strk20ProofStep, crate::Strk20ProofError> {
    use crate::{PrivacyReply, Strk20ProofPurpose as Purpose, Strk20ProofStep as Step};
    let mut step = session.advance(PrivacyReply::Start { now_ms: 0 })?;
    loop {
        let Step::Rpc { id, purpose, .. } = step else {
            return Ok(step);
        };
        let result = match purpose {
            Purpose::ChainId => json!(felt::canonical(&NetworkId::Mainnet.chain_id())),
            Purpose::Maturity | Purpose::BlockNumber => json!(block),
            Purpose::Registration => json!(["0x0"]),
            Purpose::PoolNonce => json!(nonce),
            Purpose::ProofValidity => json!([validity]),
            _ => panic!("unexpected RPC request"),
        };
        step = session.advance(PrivacyReply::Rpc {
            id,
            body: json!({"jsonrpc":"2.0","id":id,"result":result}).to_string(),
            now_ms: 0,
        })?;
    }
}

fn proof_reply(id: u64, sender: &str, key: &str) -> Vec<u8> {
    use starknet_types_core::hash::{Poseidon, StarkHash};
    use wallet_core::Felt;
    let route = crate::privacy::config::route_for(NetworkId::Mainnet).unwrap();
    let payload = [
        "0x5ca1ab1e",
        "0x2",
        "0x0",
        "0x1",
        "0x1",
        "0x1",
        "0x4",
        sender,
        key,
        "0x0",
        "0x0",
        "0x0",
    ]
    .map(|value| felt::parse(value).unwrap());
    let message = [route.pool, Felt::ZERO, Felt::from(payload.len())]
        .into_iter()
        .chain(payload)
        .collect::<Vec<_>>();
    let hash = Poseidon::hash_array(&message);
    json!({
        "jsonrpc": "2.0", "id": id, "result": {
            "l2_to_l1_messages": [{ "from_address": felt::canonical(&route.pool), "payload": payload.iter().map(felt::canonical).collect::<Vec<_>>(), "to_address": "0x0" }],
            "proof": "cHJvb2Y=",
            "proof_facts": ["0x50524f4f4632","0x5649525455414c5f534e4f53","0x1","0x5649525455414c5f534e4f5330",
                felt::canonical(&Felt::from(7000u64)), "0x1","0x1","0x1",felt::canonical(&hash)]
        }
    }).to_string().into_bytes()
}

fn account_approval(pair: &Pair, sender: &Arc<WalletCore>, callset: &str) {
    use crate::{MultisigTxStep as Step, RpcPurpose, StepReply};
    let proposal = sender
        .clone()
        .propose_multisig_strk20_account(callset.into(), pair.read_for(sender))
        .unwrap();
    let mut step = proposal.advance(StepReply::Start).unwrap();
    let mut fee_read = true;
    let id = loop {
        let Step::Rpc {
            id, purpose, body, ..
        } = step
        else {
            let Step::Proposed { intent_id } = step else {
                panic!("expected a frozen proposal, got {step:?}")
            };
            break intent_id;
        };
        let result = match purpose {
            RpcPurpose::EstimateFee if fee_read => {
                fee_read = false;
                json!(["0x0"])
            }
            RpcPurpose::ChainId => json!(felt::canonical(&NetworkId::Mainnet.chain_id())),
            RpcPurpose::Nonce => json!("0x0"),
            RpcPurpose::EstimateFee => {
                let request: Value = serde_json::from_str(&body).unwrap();
                assert!(request["params"]["request"][0]["proof_facts"].is_array());
                estimates()
            }
            _ => panic!("unexpected proposal request"),
        };
        step = proposal.advance(tx_reply(id, result)).unwrap();
    };
    super::callsets_lifecycle_tests::one_intent_per_proof_until_it_expires(pair, callset, &id);
    let first = sender.multisig_intent_read(id.clone(), NOW).unwrap();
    finish_state(&first, &pair.guids, "0x0");
    let signer = sender
        .account_records(NetworkId::Mainnet)
        .unwrap()
        .remove(0);
    sender
        .sign_multisig_intent(id.clone(), signer.id, first)
        .unwrap();

    let recipient = &pair.wallets[1];
    let import = |local: &WalletCore, remote: &WalletCore| {
        let package = crate::multisig_intents::get(remote.data_dir(), &id)
            .unwrap()
            .unwrap()
            .package();
        let wire = serde_json::to_string(&package).unwrap();
        assert!(!wire.contains("cHJvb2Y="));
        let read =
            crate::MultisigStateRead::new(NetworkId::Mainnet, pair.record.address.clone()).unwrap();
        finish_state(&read, &pair.guids, "0x0");
        local
            .import_multisig_intent(wire, read, TokenPreferences::new(None))
            .unwrap();
    };
    import(recipient, sender);
    let read = recipient.multisig_intent_read(id.clone(), NOW).unwrap();
    finish_state(&read, &pair.guids, "0x0");
    let signer = recipient
        .account_records(NetworkId::Mainnet)
        .unwrap()
        .remove(0);
    recipient
        .sign_multisig_intent(id.clone(), signer.id, read)
        .unwrap();
    let read = recipient.multisig_intent_read(id.clone(), NOW).unwrap();
    finish_state(&read, &pair.guids, "0x0");
    assert!(recipient
        .clone()
        .submit_multisig_intent(id.clone(), read)
        .is_err());
    import(sender, recipient);

    let read = sender.multisig_intent_read(id.clone(), NOW).unwrap();
    finish_state(&read, &pair.guids, "0x0");
    let submit = sender
        .clone()
        .submit_multisig_intent(id.clone(), read)
        .unwrap();
    let mut step = submit.advance(StepReply::Start).unwrap();
    loop {
        let Step::Rpc {
            id: rpc_id,
            purpose,
            is_write,
            body,
        } = step
        else {
            panic!("expected a proof submit request, got {step:?}");
        };
        if is_write {
            let journal = sender
                .data_dir()
                .join(wallet_core::send::maturity_store::MATURITY_FILE);
            assert!(journal.exists());
            let request: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(request["params"]["invoke_transaction"]["proof"], "cHJvb2Y=");
            assert!(matches!(
                submit
                    .advance(StepReply::TransportFailure {
                        id: rpc_id,
                        now_ms: NOW
                    })
                    .unwrap(),
                Step::Failed {
                    failure: crate::MultisigTxFailure::SubmissionIndeterminate
                }
            ));
            break;
        }
        let result = match purpose {
            RpcPurpose::AcceptedBlock if body.contains("starknet_blockNumber") => json!(7040),
            RpcPurpose::AcceptedBlock => json!(["0x100"]),
            RpcPurpose::EstimateFee => estimates(),
            RpcPurpose::Nonce => json!("0x0"),
            RpcPurpose::ChainId => json!(felt::canonical(&NetworkId::Mainnet.chain_id())),
            _ => panic!("unexpected request"),
        };
        step = submit.advance(tx_reply(rpc_id, result)).unwrap();
    }

    super::callsets_refresh_tests::a_refresh_journals_a_proof_found_on_chain(pair, &id);
    let restarted = new_core(&pair.dirs[0]);
    restarted.unlock(PASSWORD.into()).unwrap();
    let read = restarted.multisig_intent_read(id.clone(), NOW).unwrap();
    finish_state(&read, &pair.guids, "0x1");
    let status = read.next_request().unwrap();
    let crate::StepReply::Rpc { body, .. } = tx_reply(
        status.id,
        json!({"finality_status":"ACCEPTED_ON_L2","execution_status":"SUCCEEDED"}),
    ) else {
        unreachable!()
    };
    read.accept_response(status.id, body).unwrap();
    let sent = restarted.clone().submit_multisig_intent(id.clone(), read);
    assert!(sent.is_err());
    super::callsets_lifecycle_tests::a_sent_intent_keeps_its_callset(pair, callset, &id);
    let journal = restarted
        .data_dir()
        .join(wallet_core::send::maturity_store::MATURITY_FILE);
    let journal: Value = serde_json::from_slice(&std::fs::read(journal).unwrap()).unwrap();
    assert_eq!(journal[0]["state"], "submitted");
}

pub(super) fn estimates() -> Value {
    json!([{"l1_gas_consumed":"0x3","l1_gas_price":"0x1","l1_data_gas_consumed":"0x2",
        "l1_data_gas_price":"0x1","l2_gas_consumed":"0x4","l2_gas_price":"0x1","overall_fee":"0x9","unit":"FRI"}])
}

pub(super) fn tx_reply(id: u64, value: Value) -> crate::StepReply {
    crate::StepReply::rpc(
        id,
        json!({"jsonrpc":"2.0","id":id,"result":value}).to_string(),
        NOW,
    )
}

pub(super) fn finish_state(read: &crate::MultisigStateRead, guids: &[String], nonce: &str) {
    let mut signers = vec![json!(format!("0x{:x}", guids.len()))];
    signers.extend(guids.iter().map(|guid| json!(guid)));
    for result in [
        json!(felt::canonical(&NetworkId::Mainnet.chain_id())),
        json!({"block_hash":"0xabc","block_number":7040}),
        json!(argent_multisig::class_hash()),
        json!(["0x2"]),
        Value::Array(signers),
        json!(nonce),
    ] {
        let request = read.next_request().unwrap();
        let crate::StepReply::Rpc { body, .. } = tx_reply(request.id, result) else {
            unreachable!()
        };
        read.accept_response(request.id, body).unwrap();
    }
}
