//! A proof-bearing write answered by a JSON-RPC error with no numeric code. The extension reads
//! it as a transport failure (`isTransportRpcError`, `runRpcBroadcast`): the write may have gone,
//! so the maturity journal stays for a later resolution, never restored as a refusal would be.

use serde_json::json;
use starknet_wallet_core::send::judge::{answer, write, WriteAnswer};
use starknet_wallet_core::send::maturity::MaturityRecord;
use starknet_wallet_core::send::types::{SendFailureCode as Code, StepReply};
use starknet_wallet_core::{felt, Felt};

use crate::plan_support::Host;
use crate::strk20_invoke_parity::reply;
use crate::strk20_maturity_plan::{failure, line, reviewed, scope, signed_hash, store, to_write};

#[test]
fn a_write_error_without_a_numeric_code_keeps_the_journal() {
    let floor = MaturityRecord::Released { accepted_block: 5 };
    for error in [
        json!({"message": "upstream timed out"}),
        json!({"code": "55", "message": "Account validation failed"}),
    ] {
        let (host, line) = (Host::new(), line());
        let scope = scope(&host, &line);
        store(&host).write(&scope, Some(&floor)).unwrap();
        let mut plan = reviewed(&host, &host, &line);
        let step = plan.advance(&host, StepReply::Confirm).unwrap();
        let id = to_write(&mut plan, &host, &line, step);
        let answer = json!({"jsonrpc": "2.0", "error": error});
        let step = plan.advance(&host, reply(id, &answer)).unwrap();
        let failure = failure(&step);
        assert_eq!(failure.code, Code::SubmissionIndeterminate);
        assert_eq!(failure.hash, Some(felt::canonical(&signed_hash(&line))));
        let after = store(&host).read(&scope).unwrap().unwrap();
        assert!(after.names_hash(&signed_hash(&line)), "{after:?}");
        assert!(!host.live.is_live(&scope));
    }
}

fn written(error: &str) -> WriteAnswer {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"error":{error}}}"#);
    write(answer(&body, 1), &Felt::ONE)
}

#[test]
fn a_write_error_is_a_refusal_only_with_a_numeric_code() {
    assert_eq!(
        written(r#"{"code":55,"message":"Account validation failed"}"#),
        WriteAnswer::NodeError
    );
    assert_eq!(
        written(r#"{"message":"upstream timed out"}"#),
        WriteAnswer::Indeterminate
    );
    assert_eq!(
        written(r#"{"code":"20","message":"x"}"#),
        WriteAnswer::Indeterminate
    );
    assert_eq!(
        written(r#"{"code":null,"message":"x"}"#),
        WriteAnswer::Indeterminate
    );
}
