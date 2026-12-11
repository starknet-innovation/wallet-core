//! The wallet gateway's coded refusal of a broadcast (audit A3) against what the extension's own
//! code produced (`fixtures/extension-gateway-refusal.jsonl`, `bun run mobile:parity`). Each line
//! is one HTTP answer to `starknet_addInvokeTransaction`: `gatewayBroadcastRefusal`'s answer for
//! it, what `timedRpcFetch` does with it, and the text `withRpcWrite` ends with. The core's
//! `write_refusal` over Bramble's gateway hosts must give the same verdict as the transport
//! (`gateway` is `Gateway(code)`, `refused` is `RateLimited`, `response` is `None`), and
//! `gateway_refusal_message` the extension's sentence. The Argent multisig submission broadcasts
//! through the same transport (`submitPreparedArgentMultisigInvokeV3` runs `withRpcWrite` over
//! `createRpcProvider`), so its `SubmitPlan` must read each answer the same way.

use crate::multisig_proposal_mechanism::{ready_intent, submit_plan, to_write};
use crate::multisig_support::rpc_parts;
use bramble_core::catalogs::networks::WALLET_GATEWAY_HOSTS;
use serde_json::Value;
use starknet_wallet_core::send::judge::{gateway_refusal_message, write_refusal, WriteRefusal};
use starknet_wallet_core::send::multisig_invoke_plan::{MultisigFailure, MultisigStep};
use starknet_wallet_core::send::types::StepReply;

fn rows() -> Vec<Value> {
    let rows: Vec<Value> = include_str!("fixtures/extension-gateway-refusal.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(rows.iter().all(|row| row["block"] == "refusal"));
    rows
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

#[test]
fn write_refusal_reads_each_answer_as_the_extensions_transport() {
    let rows = rows();
    for row in &rows {
        let name = text(&row["name"]);
        let status = u16::try_from(row["status"].as_u64().unwrap()).unwrap();
        let ours = write_refusal(
            text(&row["body"]),
            status,
            Some(text(&row["url"])),
            WALLET_GATEWAY_HOSTS,
        );
        let expected = match text(&row["transport"]) {
            "gateway" => Some(WriteRefusal::Gateway(
                text(&row["refusal"]["code"]).to_string(),
            )),
            "refused" => {
                // The transport's refusal before the body is read; no case here is a -32005.
                assert_eq!(status, 429, "{name}");
                Some(WriteRefusal::RateLimited)
            }
            "response" => None,
            other => panic!("{name}: unknown transport outcome {other}"),
        };
        assert_eq!(ours, expected, "{name}");
    }
}

#[test]
fn each_refusal_shows_the_extensions_sentence() {
    let mut codes = Vec::new();
    for row in rows() {
        let refusal = &row["refusal"];
        if refusal.is_null() {
            continue;
        }
        let name = text(&row["name"]);
        let code = text(&refusal["code"]);
        let message = gateway_refusal_message(code);
        assert_eq!(message, refusal["message"].as_str(), "{name}");
        // The whole write path ends with the same sentence.
        assert_eq!(message, row["write"].as_str(), "{name}");
        codes.push(code.to_string());
    }
    codes.sort();
    codes.dedup();
    assert_eq!(
        codes,
        [
            "address_not_allowed",
            "invalid_screening_transaction",
            "screening_denied",
            "screening_pending",
            "screening_unavailable",
            "transaction_rejected",
        ]
    );
}

#[test]
fn the_multisig_submission_reads_each_answer_as_the_extensions_transport() {
    let intent = ready_intent();
    for row in rows() {
        let name = text(&row["name"]);
        let mut plan = submit_plan(&intent);
        let (id, _, _, is_write) = rpc_parts(&to_write(&mut plan));
        assert!(is_write, "{name}");
        let reply = StepReply::Rpc {
            id,
            body: text(&row["body"]).to_string(),
            now_ms: 0,
            status: Some(u16::try_from(row["status"].as_u64().unwrap()).unwrap()),
            url: Some(text(&row["url"]).to_string()),
        };
        let step = plan.advance(reply, &|| true).unwrap();
        match text(&row["transport"]) {
            "gateway" => assert_eq!(
                step,
                MultisigStep::GatewayRefused {
                    code: text(&row["refusal"]["code"]).to_string()
                },
                "{name}"
            ),
            "refused" => assert_eq!(
                step,
                MultisigStep::Failed(MultisigFailure::NodeError),
                "{name}"
            ),
            // Judged as JSON-RPC: never "nothing was submitted" on the gateway's word.
            _ => assert!(
                !matches!(step, MultisigStep::GatewayRefused { .. }),
                "{name}: {step:?}"
            ),
        }
    }
}
