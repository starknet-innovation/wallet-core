//! The extension's `verifyAccountClassHash` suite (`packages/platform/starknet/tests/
//! transactions/class-hash.test.ts`), with the host's endpoint loop played by `run`.

use serde_json::{json, Value};

use super::*;

const ADDRESS: &str = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcde";
// The OpenZeppelin AccountUpgradeable class hash the wallet advertises.
const EXPECTED: &str = "0x1d1777db36cdd06dd62cfde77b1b6ae06412af95d57a13dc40ac77b8a702381";
// Same felt, left-padded to 64 hex digits and upper-cased: must still match.
const EXPECTED_PADDED: &str = "0x01D1777DB36CDD06DD62CFDE77B1B6AE06412AF95D57A13DC40AC77B8A702381";
const OTHER_CLASS: &str = "0x2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3";

/// One endpoint's answer: a JSON-RPC member (`{"result": ..}` or `{"error": ..}`), or `None`
/// for a transport failure.
type Endpoint = Option<Value>;

fn reply(id: u64, endpoint: &Endpoint) -> RpcReply {
    RpcReply {
        id,
        status: 200,
        body: endpoint.as_ref().map(|member| {
            let mut body = json!({ "jsonrpc": "2.0", "id": id });
            for (key, value) in member.as_object().unwrap() {
                body[key] = value.clone();
            }
            body.to_string()
        }),
    }
}

/// Drives the read as the host does: each endpoint in turn, `restart` on `Transport`, then
/// `finish` once none is left. Returns the verdict and how many endpoints were asked.
fn run(endpoints: &[Endpoint]) -> (Result<ClassVerification, Error>, usize) {
    let mut read = ClassVerifyRead::new(ADDRESS, EXPECTED).unwrap();
    let mut asked = 0;
    for endpoint in endpoints {
        asked += 1;
        let calls = read.next_calls();
        let [call] = calls.as_slice() else {
            panic!("one call per endpoint");
        };
        let body: Value = serde_json::from_str(&call.body).unwrap();
        assert_eq!(body["method"], "starknet_getClassHashAt");
        assert_eq!(body["params"]["block_id"], "latest");
        assert_eq!(body["params"]["contract_address"], ADDRESS);
        match read.accept(reply(call.id, endpoint)) {
            ScanStep::Continue => break,
            // The host restarts only while another endpoint is left.
            ScanStep::Transport if asked < endpoints.len() => read.restart(),
            ScanStep::Transport => {}
        }
    }
    (read.finish(), asked)
}

fn result(text: &str) -> Endpoint {
    Some(json!({ "result": text }))
}

fn error(code: Option<i64>, message: &str) -> Endpoint {
    Some(match code {
        Some(code) => json!({ "error": { "code": code, "message": message } }),
        None => json!({ "error": { "message": message } }),
    })
}

fn verdict(endpoints: &[Endpoint]) -> ClassVerification {
    run(endpoints).0.unwrap()
}

#[test]
fn verified_when_the_deployed_class_matches() {
    assert_eq!(
        verdict(&[result(EXPECTED)]),
        ClassVerification::Verified {
            on_chain_class_hash: EXPECTED.into()
        }
    );
}

#[test]
fn matches_across_padding_and_case() {
    assert_eq!(
        verdict(&[result(EXPECTED_PADDED)]),
        ClassVerification::Verified {
            on_chain_class_hash: EXPECTED_PADDED.into()
        }
    );
}

#[test]
fn mismatch_carries_both_hashes() {
    assert_eq!(
        verdict(&[result(OTHER_CLASS)]),
        ClassVerification::Mismatch {
            expected_class_hash: EXPECTED.into(),
            on_chain_class_hash: OTHER_CLASS.into(),
        }
    );
}

#[test]
fn a_non_felt_answer_is_unreachable_never_verified_or_a_bogus_mismatch() {
    assert_eq!(
        verdict(&[result("not-a-felt")]),
        ClassVerification::Unreachable
    );
    // A non-string result is no felt either.
    assert_eq!(
        verdict(&[Some(json!({ "result": 7 }))]),
        ClassVerification::Unreachable
    );
}

#[test]
fn fails_over_past_a_non_felt_to_the_real_hash() {
    let (outcome, asked) = run(&[result("garbage"), result(EXPECTED)]);
    assert_eq!(
        outcome.unwrap(),
        ClassVerification::Verified {
            on_chain_class_hash: EXPECTED.into()
        }
    );
    assert_eq!(asked, 2);
}

#[test]
fn a_zero_class_is_undeployed_not_a_false_mismatch() {
    for zero in ["0x0", "0x00", "0"] {
        assert_eq!(verdict(&[result(zero)]), ClassVerification::Undeployed);
    }
}

#[test]
fn contract_not_found_is_undeployed() {
    assert_eq!(
        verdict(&[error(Some(20), "Contract not found")]),
        ClassVerification::Undeployed
    );
    // `isContractNotFoundError` reads the message as well as the code.
    assert_eq!(
        verdict(&[error(Some(-32603), "Contract not found")]),
        ClassVerification::Undeployed
    );
    // A codeless error fails over; the last one naming a missing contract still settles it.
    let (outcome, asked) = run(&[None, error(None, "contract not found")]);
    assert_eq!(outcome.unwrap(), ClassVerification::Undeployed);
    assert_eq!(asked, 2);
}

#[test]
fn a_transport_failure_on_every_endpoint_is_unreachable() {
    let (outcome, asked) = run(&[None, None]);
    assert_eq!(outcome.unwrap(), ClassVerification::Unreachable);
    assert_eq!(asked, 2);
    // HTTP 429 and a codeless error are transport-class too.
    let mut read = ClassVerifyRead::new(ADDRESS, EXPECTED).unwrap();
    let call = read.next_calls().remove(0);
    let limited = RpcReply {
        status: 429,
        ..reply(call.id, &result(EXPECTED))
    };
    assert_eq!(read.accept(limited), ScanStep::Transport);
    assert_eq!(
        verdict(&[error(None, "boom")]),
        ClassVerification::Unreachable
    );
}

#[test]
fn a_semantic_error_fails_the_read_without_failing_over() {
    let (outcome, asked) = run(&[error(Some(99), "unexpected node error"), result(EXPECTED)]);
    assert_eq!(asked, 1);
    let message = outcome.unwrap_err().to_string();
    // Fixed text: the node's never leaves.
    assert!(!message.contains("unexpected node error"), "{message}");
}

#[test]
fn an_unfinished_read_is_unreachable() {
    let mut read = ClassVerifyRead::new(ADDRESS, EXPECTED).unwrap();
    assert_eq!(read.finish().unwrap(), ClassVerification::Unreachable);
    read.next_calls();
    assert_eq!(read.finish().unwrap(), ClassVerification::Unreachable);
}

#[test]
fn a_stale_reply_from_an_earlier_attempt_is_ignored() {
    let mut read = ClassVerifyRead::new(ADDRESS, EXPECTED).unwrap();
    let first = read.next_calls().remove(0);
    assert_eq!(read.accept(reply(first.id, &None)), ScanStep::Transport);
    read.restart();
    let second = read.next_calls().remove(0);
    assert_eq!(
        read.accept(reply(first.id, &result(EXPECTED))),
        ScanStep::Continue
    );
    assert_eq!(read.finish().unwrap(), ClassVerification::Unreachable);
    assert_eq!(
        read.accept(reply(second.id, &result(OTHER_CLASS))),
        ScanStep::Continue
    );
    assert!(matches!(
        read.finish().unwrap(),
        ClassVerification::Mismatch { .. }
    ));
}

#[test]
fn refuses_invalid_inputs_before_any_read() {
    for (address, class) in [
        ("not-an-address", EXPECTED),
        ("0x0", EXPECTED),
        (ADDRESS, "0x0"),
        (ADDRESS, "not-a-class"),
    ] {
        assert!(
            ClassVerifyRead::new(address, class).is_err(),
            "{address} {class}"
        );
    }
}
