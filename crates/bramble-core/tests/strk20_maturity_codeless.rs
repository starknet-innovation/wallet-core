//! A proof-bearing write answered by a JSON-RPC error that is no refusal: one with no numeric
//! code, or DUPLICATE_TX (59). The extension reads both as an unknown outcome
//! (`runRpcBroadcast`): the write may have gone, so the maturity journal stays for a later resolution, never restored as a refusal would be.

use serde_json::json;
use starknet_wallet_core::felt;
use starknet_wallet_core::send::maturity::MaturityRecord;
use starknet_wallet_core::send::types::{SendFailureCode as Code, StepReply};

use crate::plan_support::Host;
use crate::strk20_invoke_parity::reply;
use crate::strk20_maturity_plan::{failure, line, reviewed, scope, signed_hash, store, to_write};

#[test]
fn a_write_error_that_is_no_refusal_keeps_the_journal() {
    let floor = MaturityRecord::Released { accepted_block: 5 };
    for error in [
        json!({"message": "upstream timed out"}),
        json!({"code": "55", "message": "Account validation failed"}),
        json!({"code": 59, "message": "A transaction with the same hash already exists"}),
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
