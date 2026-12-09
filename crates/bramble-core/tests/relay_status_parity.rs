//! A relay refresh's chain reads (audit A18) against the extension's own
//! (`fixtures/extension-relay-signatures.jsonl`): `refresh` (`refreshRelaySignatures` over a
//! seeded log and a logging provider stub: each read in order, its block, the rows after and the
//! stored array) and `rows` (`relayRow`'s words).

use serde_json::{json, Value};
use starknet_wallet_core::activity::relay_signatures::RelaySignature;
use starknet_wallet_core::activity::relay_status::RelayStatusRead;
use starknet_wallet_core::rpc::{Request, Response};
use starknet_wallet_core::{felt, kms};

use crate::relay_signatures_parity::{rows, Memory};

/// The extension's provider call each request is: method, block id, and for a call its contract,
/// entrypoint (by selector) and calldata.
fn logged(request: &Request) -> Value {
    let body: Value = serde_json::from_str(&request.body).unwrap();
    let params = &body["params"];
    let block_id = match &params["block_id"] {
        Value::String(tag) => json!(tag),
        other => other["block_number"].clone(),
    };
    match body["method"].as_str().unwrap() {
        "starknet_getBlockWithTxHashes" => {
            json!({ "method": "getBlockWithTxHashes", "blockId": block_id })
        }
        "starknet_call" => {
            let call = &params["request"];
            json!({
                "method": "callContract",
                "blockId": block_id,
                "contractAddress": call["contract_address"],
                "selector": call["entry_point_selector"],
                "calldata": call["calldata"],
            })
        }
        other => panic!("unexpected {other}"),
    }
}

/// The stub's answer as the host would hand it back: a result, a node's JSON-RPC error, or an
/// empty body for a failed POST.
fn reply(id: u64, answer: &Value) -> Response {
    let body = match answer.get("throws").and_then(Value::as_str) {
        Some("node") => {
            json!({"jsonrpc": "2.0", "id": id, "error": {"code": 40, "message": "Contract error"}})
                .to_string()
        }
        Some(_) => String::new(),
        None => json!({"jsonrpc": "2.0", "id": id, "result": answer}).to_string(),
    };
    Response { id, body }
}

fn expected_log(case: &Value) -> Vec<Value> {
    case["log"]
        .as_array()
        .unwrap()
        .iter()
        .map(|call| {
            let mut call = call.clone();
            if let Some(entrypoint) = call.as_object_mut().unwrap().remove("entrypoint") {
                let selector = kms::selector(entrypoint.as_str().unwrap());
                call["selector"] = json!(felt::canonical(&selector));
                call["contractAddress"] = json!(felt::canonical(
                    &felt::parse(call["contractAddress"].as_str().unwrap()).unwrap()
                ));
            }
            call
        })
        .collect()
}

#[test]
fn a_refresh_reads_and_settles_as_the_extension() {
    let cases = rows("refresh");
    assert!(cases.len() >= 15);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let storage = Memory::default();
        storage.seed(&case["seed"]);
        let log = storage.log();
        let account_id = case["accountId"].as_str().unwrap();
        let listed = log.list(account_id, "SN_SEPOLIA").unwrap();
        let address = felt::parse(case["address"].as_str().unwrap()).unwrap();
        let now = case["now"].as_u64().unwrap();
        let mut sent = Vec::new();
        let rows = match RelayStatusRead::new(&listed, &address, now) {
            None => listed,
            Some(mut read) => {
                while !read.is_done() {
                    let requests = read.requests();
                    let replies: Vec<Response> = requests
                        .iter()
                        .map(|request| {
                            assert!(request.optional, "{name}");
                            let call = logged(request);
                            let answer = match call["method"].as_str().unwrap() {
                                "getBlockWithTxHashes" => case["blockReply"].clone(),
                                _ => {
                                    let nonce = call["calldata"][0].as_str().unwrap();
                                    case["callReplies"][nonce].clone()
                                }
                            };
                            sent.push(call);
                            reply(request.id, &answer)
                        })
                        .collect();
                    read.accept(&replies);
                }
                log.update_statuses(account_id, "SN_SEPOLIA", &read.reads(), now)
                    .unwrap()
            }
        };
        // The extension's reads run in parallel; its log is in the order they were made.
        assert_eq!(sent, expected_log(&case), "{name}");
        let rows: Vec<RelaySignature> = rows;
        assert_eq!(serde_json::to_value(&rows).unwrap(), case["rows"], "{name}");
        assert_eq!(storage.stored(), case["stored"], "{name}");
    }
}
