//! A status refresh must not report a transition that the activity log could not save.
#![cfg(feature = "testing")]

use crate::send_support::*;
use bramble_core::{NetworkId, SendFailureCode, SendStep, StepReply, TxStatus};
use serde_json::json;

#[test]
fn refresh_keeps_the_hash_on_write_failure_and_retries_without_signing() {
    let (dir, core) = wallet();
    let mut node = sepolia(true);
    let send = reviewed(&core, &mut node, ACCOUNT_1);
    let step = send.advance(StepReply::Confirm).unwrap();
    run_until(&send, &core, &mut node, step, |_, write| write);
    let account = oz_id(&core, NetworkId::Sepolia, 0);
    let hash = latest_hash(&core);
    send.close();

    let refresh = |status: &str| {
        let plan = core
            .clone()
            .refresh_activity(account.clone(), hash.clone())
            .unwrap();
        let request = plan.advance(StepReply::Start).unwrap();
        let (id, method, _, write) = rpc_parts(&request);
        assert_eq!(method, "starknet_getTransactionStatus");
        assert!(!write);
        let reply = json!({"result":{"finality_status":status}});
        let step = plan.advance(rpc_reply(id, &reply)).unwrap();
        assert_eq!(plan.signatures_made(), 0);
        step
    };
    let obstacle = dir.path().join("activity.v1.json.tmp");
    for (answer, before, after) in [
        ("PRE_CONFIRMED", TxStatus::Pending, TxStatus::Preconfirmed),
        ("REJECTED", TxStatus::Preconfirmed, TxStatus::Rejected),
    ] {
        // Keep the existing file readable while blocking atomic replacement.
        std::fs::create_dir(&obstacle).unwrap();
        let failed = failure(refresh(answer));
        assert_eq!(failed.code, SendFailureCode::SubmissionIndeterminate);
        assert_eq!(failed.hash.as_deref(), Some(hash.as_str()));
        assert_eq!(core.activity(account.clone()).unwrap()[0].status, before);
        std::fs::remove_dir(&obstacle).unwrap();
        assert!(matches!(refresh(answer), SendStep::Finished {status, ..} if status == after));
        assert_eq!(core.activity(account.clone()).unwrap()[0].status, after);
    }
    assert_eq!(
        core.take_activity_notices(account.clone(), NOW)
            .unwrap()
            .len(),
        1
    );
    assert!(core.take_activity_notices(account, NOW).unwrap().is_empty());
}
