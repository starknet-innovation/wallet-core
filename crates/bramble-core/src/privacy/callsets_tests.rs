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
    let wrap: Value = serde_json::from_str(&shared.events[0]).unwrap();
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
    let again: Value = serde_json::from_str(&again.events[0]).unwrap();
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
    let reply: Value = serde_json::from_str(&reply.events[0]).unwrap();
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
    let reply = proof_reply(request["id"].as_u64().unwrap());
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
}

fn hold(session: &crate::Strk20CallSetPreparation) -> crate::Strk20CallSetReview {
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

fn proof_reply(id: u64) -> Vec<u8> {
    use starknet_types_core::hash::{Poseidon, StarkHash};
    use wallet_core::Felt;
    let route = crate::privacy::config::route_for(NetworkId::Mainnet).unwrap();
    let class = Felt::from(0x5ca1ab1eu64);
    let hash = Poseidon::hash_array(&[route.pool, Felt::ZERO, Felt::TWO, class, Felt::ZERO]);
    json!({
        "jsonrpc": "2.0", "id": id, "result": {
            "l2_to_l1_messages": [{ "from_address": felt::canonical(&route.pool), "payload": [felt::canonical(&class), "0x0"], "to_address": "0x0" }],
            "proof": "cHJvb2Y=",
            "proof_facts": ["0x50524f4f4632","0x5649525455414c5f534e4f53","0x1","0x5649525455414c5f534e4f5330",
                felt::canonical(&Felt::from(7000u64)), "0x1","0x1","0x1",felt::canonical(&hash)]
        }
    }).to_string().into_bytes()
}
