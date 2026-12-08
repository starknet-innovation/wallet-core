//! A refresh's recovery of a proof-bearing stale intent (audit A20): found on chain, it is
//! journaled in the STRK20 maturity store, as `recoverStaleArgentIntent` journals it through
//! `journalObservedSubmission`, before it moves to submitted. The extension's `recover` fixture
//! has no proof-bearing case, so this one is the core's own: the co-owner whose copy of the
//! registration's account intent is fully signed, on Mainnet (the network with a pool route).

use super::callsets_tests::finish_state;
use super::*;
use wallet_core::send::multisig_intent::IntentState;

/// Answers `read`'s one status lookup, of `hash`, with `reply` (its `result` or `error`).
fn answer_lookup(read: &crate::MultisigStateRead, hash: &str, reply: Value) {
    let request = read.next_request().expect("a status lookup");
    let sent: Value = serde_json::from_str(&request.body).unwrap();
    assert_eq!(sent["method"], "starknet_getTransactionStatus");
    assert_eq!(sent["params"]["transaction_hash"], hash);
    let mut reply = reply;
    reply["jsonrpc"] = json!("2.0");
    reply["id"] = json!(request.id);
    read.accept_response(request.id, reply.to_string()).unwrap();
    assert!(read.next_request().is_none());
}

/// `recipient` holds the fully signed intent `id`; nothing of it has reached its maturity store.
pub(super) fn a_refresh_journals_a_proof_found_on_chain(pair: &Pair, id: &str) {
    let recipient = &pair.wallets[1];
    let dir = recipient.data_dir();
    let intent = crate::multisig_intents::get(dir, id).unwrap().unwrap();
    assert!(intent.prepared.proof_facts.is_some());
    let hash = intent.prepared.transaction_hash.clone();
    let journal = dir.join(wallet_core::send::maturity_store::MATURITY_FILE);
    assert!(!journal.exists());

    // A submit that finds the nonce moved and its hash unknown stores it stale.
    let read = recipient.multisig_intent_read(id.into(), NOW).unwrap();
    finish_state(&read, &pair.guids, "0x1");
    answer_lookup(
        &read,
        &hash,
        json!({"error": {"code": 29, "message": "Transaction hash not found"}}),
    );
    assert!(recipient
        .clone()
        .submit_multisig_intent(id.into(), read)
        .is_err());
    let stale = crate::multisig_intents::get(dir, id).unwrap().unwrap();
    assert_eq!(stale.state, IntentState::Stale);
    assert!(!journal.exists());

    // The refresh looks its hash up, finds it accepted, journals it, then moves it.
    let read = recipient
        .multisig_refresh_read(pair.record.id.clone(), NOW)
        .unwrap();
    finish_state(&read, &pair.guids, "0x1");
    answer_lookup(
        &read,
        &hash,
        json!({"result": {"finality_status": "ACCEPTED_ON_L2", "execution_status": "SUCCEEDED"}}),
    );
    recipient
        .refresh_multisig(pair.read.clone(), None, Some(read))
        .unwrap();
    let submitted = crate::multisig_intents::get(dir, id).unwrap().unwrap();
    assert_eq!(submitted.state, IntentState::Submitted);
    assert_eq!(
        submitted.broadcast_transaction_hash.as_deref(),
        Some(hash.as_str())
    );
    let journal: Value = serde_json::from_slice(&std::fs::read(journal).unwrap()).unwrap();
    assert_eq!(journal[0]["state"], "submitted");
    assert_eq!(journal[0]["transactionHash"], hash);
}
