use super::*;
use crate::wallet_privacy_support::{StillClock, PASSWORD};

fn public_rpc(step: Step, method: &str) -> u64 {
    let Step::Proof {
        step: Strk20ProofStep::Rpc { id, body, .. },
    } = step
    else {
        panic!("expected an RPC");
    };
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["method"],
        method
    );
    id
}

#[test]
fn a_gateway_error_keeps_the_attempt_until_finalized_pool_state_resolves_it() {
    let (dir, core) = wallet();
    let script = Script::new(&core, Strk20SpendKind::Unshield);
    let session = script.open(&core);
    assert!(matches!(
        script.review(&session).unwrap(),
        Step::Review { .. }
    ));
    let Step::RelayExecute { id, .. } = script
        .drive(&session, session.confirm(NOW).unwrap(), true)
        .unwrap()
    else {
        panic!("expected a relay write");
    };
    assert!(matches!(
        session
            .advance(http(id, 502, json!({"error": "gateway"})))
            .unwrap(),
        Step::OutcomeUnknown,
    ));
    drop(session);
    drop(core);

    let reopened =
        WalletCore::new(dir.path().to_string_lossy().into(), Arc::new(StillClock)).unwrap();
    reopened.unlock(PASSWORD.into()).unwrap();
    let session = script.open(&reopened);
    assert!(matches!(
        script.review(&session).unwrap(),
        Step::Review { .. }
    ));
    let tip = public_rpc(session.confirm(NOW).unwrap(), "starknet_blockNumber");
    let block = public_rpc(
        session.advance(rpc(tip, json!(7010))).unwrap(),
        "starknet_getBlockWithTxHashes",
    );
    let slot = public_rpc(
        session
            .advance(rpc(
                block,
                json!({
                    "block_number": 7000, "block_hash": "0xb", "status": "ACCEPTED_ON_L1",
                }),
            ))
            .unwrap(),
        "starknet_getStorageAt",
    );
    let tip = public_rpc(
        session.advance(rpc(slot, json!("0x1"))).unwrap(),
        "starknet_blockNumber",
    );
    let _readiness = public_rpc(
        session.advance(rpc(tip, json!(7011))).unwrap(),
        "starknet_getClassHashAt",
    );
    let record: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join(MATURITY_FILE)).unwrap()).unwrap();
    assert_eq!(record[0]["state"], "released");
    assert_eq!(record[0]["acceptedBlock"], 7000);
}

#[test]
fn locking_or_cancelling_proof_work_keeps_the_relay_idle() {
    let (dir, core) = wallet();
    let script = Script::new(&core, Strk20SpendKind::PrivateSend);
    let session = script.open(&core);
    script.review(&session).unwrap();
    let first = session.confirm(NOW).unwrap();
    assert!(!session.cancel());
    assert!(script.drive(&session, first, true).is_err());
    let session = script.open(&core);
    script.review(&session).unwrap();
    let first = session.confirm(NOW).unwrap();
    core.lock();
    assert!(script.drive(&session, first, true).is_err());
    assert!(!dir.path().join(MATURITY_FILE).exists());
}

#[test]
fn refuses_to_dispatch_when_the_journal_cannot_be_written() {
    let (dir, core) = wallet();
    let script = Script::new(&core, Strk20SpendKind::Unshield);
    let session = script.open(&core);
    script.review(&session).unwrap();
    let first = session.confirm(NOW).unwrap();
    std::fs::create_dir(dir.path().join(format!("{MATURITY_FILE}.tmp"))).unwrap();
    assert!(script.drive(&session, first, true).is_err());
    assert!(!dir.path().join(MATURITY_FILE).exists());
}

#[test]
fn refuses_a_changed_fee_or_expired_proof_before_dispatch() {
    let (dir, core) = wallet();
    let mut script = Script::new(&core, Strk20SpendKind::Unshield);
    script.relay_pool_fee = "0x2b";
    let session = script.open(&core);
    script.review(&session).unwrap();
    let first = session.confirm(NOW).unwrap();
    assert!(matches!(
        script.drive(&session, first, true),
        Err(Strk20SpendError::ReviewChanged)
    ));

    script.relay_pool_fee = "0x2a";
    script.proof_validity = "0xa";
    let session = script.open(&core);
    script.review(&session).unwrap();
    let first = session.confirm(NOW).unwrap();
    assert!(matches!(
        script.drive(&session, first, true),
        Err(Strk20SpendError::ProofExpired)
    ));
    assert!(!dir.path().join(MATURITY_FILE).exists());
}

#[test]
fn a_late_success_still_records_the_hash_of_the_handed_off_write() {
    use bramble_core::HostClock;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestClock(AtomicU64);
    impl HostClock for TestClock {
        fn monotonic_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }

        fn boot_id(&self) -> String {
            "boot".into()
        }
    }

    let (dir, core) = wallet();
    drop(core);
    let clock = Arc::new(TestClock(AtomicU64::new(1_000_000)));
    let core = WalletCore::new(dir.path().to_string_lossy().into(), clock.clone()).unwrap();
    core.unlock(PASSWORD.into()).unwrap();
    let script = Script::new(&core, Strk20SpendKind::Unshield);
    let session = script.open(&core);
    script.review(&session).unwrap();
    let first = session.confirm(NOW).unwrap();
    let Step::RelayExecute {
        id, deadline_ms, ..
    } = script.drive(&session, first, true).unwrap()
    else {
        panic!("expected a relay write");
    };
    clock.0.store(deadline_ms + 1, Ordering::SeqCst);
    assert!(matches!(
        session.advance(http(id, 200, response(id, json!({"transaction_hash": "0xabc"})))).unwrap(),
        Step::Submitted { transaction_hash } if transaction_hash == "0xabc"
    ));
    let record: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join(MATURITY_FILE)).unwrap()).unwrap();
    assert_eq!(record[0]["transactionHash"], "0xabc");
}

#[test]
fn unbound_facts_stop_before_relay_handoff_and_journaling() {
    use bramble_core::Strk20ProofError;

    let (dir, core) = wallet();
    let mut script = Script::new(&core, Strk20SpendKind::Unshield);
    script.corrupt_facts = true;
    let session = script.open(&core);
    script.review(&session).unwrap();
    let first = session.confirm(NOW).unwrap();
    assert!(matches!(
        script.drive(&session, first, true),
        Err(Strk20SpendError::Proof {
            error: Strk20ProofError::Refused
        })
    ));
    assert!(!dir.path().join(MATURITY_FILE).exists());
}
