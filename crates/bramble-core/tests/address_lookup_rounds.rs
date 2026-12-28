//! `AddressLookup` when the host's replies and its rounds get out of step: a reply handed in
//! again after its round, and two `submit` calls racing over one round. Neither may be judged as
//! the answer to another round's question, nor end the lookup without a reason.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use std::collections::HashSet;
use std::sync::{Arc, Barrier};

use bramble_core::{
    AddressLookup, CoreError, NetworkId, RecoveryCandidate, RpcRequest, RpcResponse, WalletCore,
};
use serde_json::{json, Value};

use crate::address_import_parity::{answer, base, finds};

const UNAVAILABLE: &str = "account lookup unavailable";
const GET_SIGNERS: &str = "0x2b8faca80de28f81027b46c4f3cb534c44616e721ae9f1e96539c6b54a1d932";

fn find(name: &str) -> Value {
    finds().into_iter().find(|row| row["name"] == name).unwrap()
}

fn start(core: &Arc<WalletCore>, row: &Value) -> Arc<AddressLookup> {
    let address = row["address"].as_str().unwrap().to_string();
    AddressLookup::new(core.clone(), NetworkId::Mainnet, address).unwrap()
}

fn reason(outcome: Result<Option<RecoveryCandidate>, CoreError>) -> String {
    match outcome {
        Err(CoreError::InvalidInput { reason }) => reason,
        other => panic!("not a refusal: {other:?}"),
    }
}

/// The guardian and the other wallet's pool key are what the advisory round reads. Every reply
/// of the owner rounds is handed in again ahead of the round's own.
#[test]
fn a_stale_owner_reply_never_answers_an_advisory_read() {
    let (_dir, core) = base();
    let row = find("a guardian and privacy set up elsewhere");
    let lookup = start(&core, &row);
    let mut handed_in: Vec<RpcResponse> = Vec::new();
    for _ in 0..8 {
        let requests = lookup.requests();
        let reply = |sent: &[RpcRequest]| {
            sent.iter()
                .map(|request| answer(request, &row["reading"], true, "0x123"))
                .collect::<Vec<_>>()
        };
        handed_in.extend(reply(&requests.primary));
        let outcome = lookup.submit(handed_in.clone(), reply(&requests.witness));
        if let Some(found) = outcome.unwrap() {
            assert_eq!(json!(found.hint), row["row"]["hint"]);
            assert!(found.note.is_some(), "the other wallet's pool key is lost");
            return;
        }
    }
    panic!("the lookup did not end");
}

/// A Braavos account whose strong signer is being removed asks for every kind of round: the
/// owner read, the advisory reads, then the latest block.
#[test]
fn no_two_primary_requests_share_an_id() {
    let (_dir, core) = base();
    let row = find("braavos running its current implementation");
    let owner = &row["reading"]["ownerPublicKey"];
    let lookup = start(&core, &row);
    let (mut seen, mut asked_block) = (HashSet::new(), false);
    let mut reply = |request: &RpcRequest| {
        let sent: Value = serde_json::from_str(&request.body).unwrap();
        let call = &sent["params"]["request"];
        let result = if sent["method"] == "starknet_getBlockWithTxHashes" {
            asked_block = true;
            json!({"timestamp": 1})
        } else if call["entry_point_selector"] == GET_SIGNERS {
            json!(["0x1", owner, "0x1", "0x5", "0x0"])
        } else if sent["method"] == "starknet_call" && call["calldata"] == json!([]) {
            json!(["0x64"]) // The deferred removal's time.
        } else {
            return answer(request, &row["reading"], false, "0x0");
        };
        RpcResponse {
            id: request.id,
            body: json!({"jsonrpc": "2.0", "id": request.id, "result": result}).to_string(),
        }
    };
    let mut found = None;
    for _ in 0..8 {
        let requests = lookup.requests();
        for request in &requests.primary {
            assert!(seen.insert(request.id), "id {} was reused", request.id);
        }
        let primary = requests.primary.iter().map(&mut reply).collect();
        let witness = requests.witness.iter().map(&mut reply).collect();
        found = lookup.submit(primary, witness).unwrap();
        if found.is_some() {
            break;
        }
    }
    assert!(found.is_some() && asked_block);
}

/// One round's replies handed in by several calls at once: the first call judges them, and the
/// second finds no reply to the next round's requests, which is a failed POST and ends the
/// lookup. Which thread is first varies; the outcomes do not.
#[test]
fn overlapping_submits_never_judge_another_rounds_requests() {
    const CALLS: usize = 8;
    let (_dir, core) = base();
    let row = find("argent on this wallet's ladder");
    for _ in 0..500 {
        let lookup = start(&core, &row);
        let requests = lookup.requests();
        let reply = |sent: &[RpcRequest]| {
            sent.iter()
                .map(|request| answer(request, &row["reading"], false, "0x0"))
                .collect::<Vec<_>>()
        };
        let (primary, witness) = (reply(&requests.primary), reply(&requests.witness));
        let barrier = Barrier::new(CALLS);
        let submit = || {
            let (primary, witness) = (primary.clone(), witness.clone());
            barrier.wait();
            lookup.submit(primary, witness)
        };
        let outcomes: Vec<_> = std::thread::scope(|scope| {
            let calls: Vec<_> = (0..CALLS).map(|_| scope.spawn(submit)).collect();
            calls.into_iter().map(|call| call.join().unwrap()).collect()
        });
        let (judged, refused): (Vec<_>, Vec<_>) =
            outcomes.into_iter().partition(|outcome| outcome.is_ok());
        assert!(matches!(judged[..], [Ok(None)]), "{judged:?}");
        for outcome in refused {
            assert_eq!(reason(outcome), UNAVAILABLE);
        }
    }
}
