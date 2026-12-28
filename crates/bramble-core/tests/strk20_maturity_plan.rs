//! The maturity store inside a proof-bearing plan (`plan_proof`): the claim on the scope, the
//! resolution of a `submitting` record, the receipt of a submitted prior write, the wall-clock
//! budget, and the journal around the write. The batch and the node's replies are
//! `extension-strk20-invoke.jsonl`'s (`strk20_invoke_parity`), with the store's cases from the
//! extension's `maturity.test.ts`, `maturity-resolution.test.ts` and `maturity-review-fixes.test.ts`.

use serde_json::{json, Value};
use starknet_wallet_core::allowances::calls::AllowanceChange;
use starknet_wallet_core::send::judge::{Observation, TxStatus};
use starknet_wallet_core::send::maturity::{
    Claim, MaturityRecord, MaturityScope, Route, SignedSubmission, PRIOR_WRITE_STRANDED,
    PRIOR_WRITE_UNRESOLVED, SERVICE_UNAVAILABLE,
};
use starknet_wallet_core::send::maturity_store::{MaturityStore, MATURITY_FILE};
use starknet_wallet_core::send::plan::{Invoke, Kind, PendingRecord, Plan, PlanHost, SignRefusal};
use starknet_wallet_core::send::proof_invoke::ProofSubmission;
use starknet_wallet_core::send::review_flags::ReviewContext;
use starknet_wallet_core::send::types::{
    SendFailure, SendFailureCode as Code, SendStep, StepReply,
};
use starknet_wallet_core::send::{plan, rpc_bodies};
use starknet_wallet_core::{felt, Felt, StarkSignature};

use crate::plan_support::{f, Host, NOW};
use crate::strk20_invoke_parity::{account, calls, network, of_kind, proof, reply, rpc, MATURITY};

pub(crate) fn line() -> Value {
    of_kind("rpc")[1].clone()
}

pub(crate) fn scope(host: &Host, line: &Value) -> MaturityScope {
    let pool = calls(line).last().unwrap().contract_address;
    MaturityScope::of(network(line), &account(host, network(line)).address, pool).unwrap()
}

pub(crate) fn store(host: &Host) -> MaturityStore<'_> {
    MaturityStore::new(&host.storage)
}

/// The fixture's proof-bearing batch, reviewed: the plan waits at `Review`.
pub(crate) fn reviewed(host: &dyn PlanHost, wallet: &Host, line: &Value) -> Plan {
    let account = account(wallet, network(line));
    let calls = calls(line);
    let pool = calls.last().unwrap().contract_address;
    let submission = ProofSubmission {
        proof: proof(line).unwrap(),
        maturity: MATURITY,
    };
    let invoke = Invoke::reviewed(
        &account,
        calls,
        &bramble_core::SEND_POLICY,
        &ReviewContext::default(),
    )
    .unwrap()
    .with_proof(&pool, submission)
    .unwrap();
    let mut plan = Plan::new(
        account,
        Kind::Invoke(Box::new(invoke)),
        bramble_core::SEND_POLICY,
    );
    let mut step = plan.advance(host, StepReply::Start).unwrap();
    while let SendStep::Rpc { id, body, .. } = &step {
        step = plan
            .advance(host, reply(*id, &recorded(line, "review", body)))
            .unwrap();
    }
    assert_eq!(step, SendStep::Review);
    plan
}

/// The recorded reply in `phase` to the request `body` names.
fn recorded(line: &Value, phase: &str, body: &str) -> Value {
    let method = serde_json::from_str::<Value>(body).unwrap()["method"].clone();
    let exchanges = line[phase].as_array().unwrap();
    exchanges
        .iter()
        .find(|e| e["body"]["method"] == method)
        .unwrap()["reply"]
        .clone()
}

fn method(step: &SendStep) -> String {
    let (_, body) = rpc(step);
    serde_json::from_str::<Value>(body).unwrap()["method"]
        .as_str()
        .unwrap()
        .into()
}

/// Answers the submit's reads from the transcript until the write is asked for; its id.
pub(crate) fn to_write(
    plan: &mut Plan,
    host: &dyn PlanHost,
    line: &Value,
    mut step: SendStep,
) -> u64 {
    loop {
        let (id, body) = rpc(&step);
        if method(&step) == "starknet_addInvokeTransaction" {
            return id;
        }
        step = plan
            .advance(host, reply(id, &recorded(line, "submit", body)))
            .unwrap();
    }
}

pub(crate) fn failure(step: &SendStep) -> &SendFailure {
    match step {
        SendStep::Failed { failure } => failure,
        other => panic!("{other:?}"),
    }
}

fn refused_with(step: &SendStep, detail: &str) {
    let failure = failure(step);
    assert_eq!(failure.code, Code::PreparationUnavailable);
    assert_eq!(failure.hash, None);
    assert_eq!(failure.detail.as_deref(), Some(detail));
}

fn ok(id: u64, result: Value) -> StepReply {
    reply(id, &json!({"jsonrpc": "2.0", "result": result}))
}

pub(crate) fn signed_hash(line: &Value) -> Felt {
    f(line["transactionHash"].as_str().unwrap())
}

#[test]
fn the_write_is_journaled_before_it_leaves_and_recorded_once_accepted() {
    let (host, line) = (Host::new(), line());
    let scope = scope(&host, &line);
    let mut plan = reviewed(&host, &host, &line);
    let step = plan.advance(&host, StepReply::Confirm).unwrap();
    assert!(host.live.is_live(&scope));
    let id = to_write(&mut plan, &host, &line, step);
    let hash = signed_hash(&line);
    let journal = MaturityRecord::Submitting(Claim::Signed(SignedSubmission {
        transaction_hash: hash,
        sender: account(&host, network(&line)).address,
        nonce: Felt::from(7u8),
    }));
    assert_eq!(store(&host).read(&scope).unwrap(), Some(journal));
    let accepted = &line["submit"].as_array().unwrap()[6]["reply"];
    let step = plan.advance(&host, reply(id, accepted)).unwrap();
    assert_eq!(
        step,
        SendStep::Broadcast {
            hash: felt::canonical(&hash)
        }
    );
    let submitted = MaturityRecord::Submitted {
        transaction_hash: hash,
        accepted_block: None,
    };
    assert_eq!(store(&host).read(&scope).unwrap(), Some(submitted));
    assert!(!host.live.is_live(&scope));
}

#[test]
fn a_refused_write_restores_the_record_and_a_lost_answer_keeps_the_journal() {
    let floor = MaturityRecord::Released { accepted_block: 5 };
    let refusal =
        json!({"jsonrpc": "2.0", "error": {"code": 55, "message": "Account validation failed"}});
    // HTTP 429 and the wallet gateway's coded refusal (which sent nothing) restore it too.
    let http = |id, status: u16, url: &str| StepReply::Rpc {
        id,
        body: r#"{"error":"screening_pending"}"#.into(),
        now_ms: NOW,
        status: Some(status),
        url: Some(url.into()),
    };
    for case in ["node", "lost", "429", "gateway"] {
        let (host, line) = (Host::new(), line());
        let scope = scope(&host, &line);
        store(&host).write(&scope, Some(&floor)).unwrap();
        let mut plan = reviewed(&host, &host, &line);
        let step = plan.advance(&host, StepReply::Confirm).unwrap();
        let id = to_write(&mut plan, &host, &line, step);
        let answer = match case {
            "node" => reply(id, &refusal),
            "lost" => StepReply::TransportFailure { id, now_ms: NOW },
            "429" => http(id, 429, "https://rpc.example/key"),
            _ => http(
                id,
                503,
                "https://wallet.nodes.starknet.org/rpc/sepolia/v0_10",
            ),
        };
        let failed = failure(&plan.advance(&host, answer).unwrap()).clone();
        let hash = Some(felt::canonical(&signed_hash(&line)));
        if case == "gateway" {
            assert_eq!((failed.code, failed.hash), (Code::GatewayRefused, None));
        } else {
            assert_eq!(failed.hash, hash, "{case}");
        }
        let after = store(&host).read(&scope).unwrap().unwrap();
        if case == "lost" {
            assert!(after.names_hash(&signed_hash(&line)), "{after:?}");
        } else {
            assert_eq!(after, floor, "{case}");
        }
        assert!(!host.live.is_live(&scope));
    }
}

#[test]
fn a_journal_that_cannot_be_written_sends_nothing() {
    let (host, line) = (Host::new(), line());
    let mut plan = reviewed(&host, &host, &line);
    let mut step = plan.advance(&host, StepReply::Confirm).unwrap();
    // The second nonce read is the one the write is signed over; its answer signs and journals.
    let mut nonces = 0;
    while nonces < 2 {
        let (id, body) = rpc(&step);
        if method(&step) == "starknet_getNonce" {
            nonces += 1;
            host.storage.fail_writes.set(nonces == 2);
        }
        step = plan
            .advance(&host, reply(id, &recorded(&line, "submit", body)))
            .unwrap();
    }
    refused_with(&step, SERVICE_UNAVAILABLE);
    assert_eq!(plan.interrupted_failure(), None);
    assert!(
        host.records.borrow().is_empty(),
        "no pending record: nothing left"
    );
}

#[test]
fn one_send_holds_a_scope_until_it_ends() {
    let (host, line) = (Host::new(), line());
    let mut first = reviewed(&host, &host, &line);
    let mut second = reviewed(&host, &host, &line);
    let step = first.advance(&host, StepReply::Confirm).unwrap();
    assert_eq!(method(&step), "starknet_blockNumber");
    let step = second.advance(&host, StepReply::Confirm).unwrap();
    refused_with(&step, PRIOR_WRITE_UNRESOLVED);
    assert_eq!(store(&host).read(&scope(&host, &line)).unwrap(), None);
    // A plan dropped mid-wait frees its scope.
    drop(first);
    let mut third = reviewed(&host, &host, &line);
    let step = third.advance(&host, StepReply::Confirm).unwrap();
    assert_eq!(method(&step), "starknet_blockNumber");
    third.close();
    assert!(!host.live.is_live(&scope(&host, &line)));
}

#[test]
fn a_plan_sends_under_the_claim_its_proof_was_prepared_under() {
    let (host, line) = (Host::new(), line());
    let scope = scope(&host, &line);
    let prepared = host.live.claim(&scope).unwrap();
    // Held by the preparation, the scope refuses a plan of its own...
    let mut own = reviewed(&host, &host, &line);
    refused_with(
        &own.advance(&host, StepReply::Confirm).unwrap(),
        PRIOR_WRITE_UNRESOLVED,
    );
    // ...but a plan handed that claim goes on to its wait, holding the scope until it ends.
    let mut plan = reviewed(&host, &host, &line).with_scope_claim(prepared);
    let step = plan.advance(&host, StepReply::Confirm).unwrap();
    assert_eq!(method(&step), "starknet_blockNumber");
    assert!(host.live.is_live(&scope));
    plan.close();
    assert!(!host.live.is_live(&scope));

    let mut plan = reviewed(&host, &host, &line).with_scope_claim(host.live.claim(&scope).unwrap());
    plan.close();
    assert!(!host.live.is_live(&scope));

    let other_host = Host::new();
    let mut plan =
        reviewed(&host, &host, &line).with_scope_claim(other_host.live.claim(&scope).unwrap());
    refused_with(
        &plan.advance(&host, StepReply::Confirm).unwrap(),
        SERVICE_UNAVAILABLE,
    );
    assert!(!other_host.live.is_live(&scope));

    // A claim on another scope is refused.
    let other = MaturityScope::of(network(&line), &Felt::from(0xabcu64), scope.pool).unwrap();
    let mut plan = reviewed(&host, &host, &line).with_scope_claim(host.live.claim(&other).unwrap());
    refused_with(
        &plan.advance(&host, StepReply::Confirm).unwrap(),
        SERVICE_UNAVAILABLE,
    );
}

#[test]
fn a_stuck_signed_write_is_resolved_on_chain_before_the_wait() {
    let (host, line) = (Host::new(), line());
    let scope = scope(&host, &line);
    let stuck = Felt::from(0x456u32);
    let marker = MaturityRecord::Submitting(Claim::Signed(SignedSubmission {
        transaction_hash: stuck,
        sender: Felt::from(0xdefu32),
        nonce: Felt::from(5u8),
    }));
    // Rejected: released, then the wait and the submit go on as on a clean scope.
    store(&host).write(&scope, Some(&marker)).unwrap();
    let mut plan = reviewed(&host, &host, &line);
    let step = plan.advance(&host, StepReply::Confirm).unwrap();
    let (id, body) = rpc(&step);
    assert_eq!(body, rpc_bodies::transaction_status(id, &stuck));
    let step = plan
        .advance(&host, ok(id, json!({"finality_status": "REJECTED"})))
        .unwrap();
    assert_eq!(method(&step), "starknet_blockNumber");
    assert_eq!(store(&host).read(&scope).unwrap(), None);
    to_write(&mut plan, &host, &line, step);

    // Not found while its nonce is unspent: closed, the marker kept, nothing signed.
    let host = Host::new();
    store(&host).write(&scope, Some(&marker)).unwrap();
    let mut plan = reviewed(&host, &host, &line);
    let not_found =
        json!({"jsonrpc": "2.0", "error": {"code": 29, "message": "Transaction hash not found"}});
    let mut step = plan.advance(&host, StepReply::Confirm).unwrap();
    for answer in [
        not_found,
        json!({"jsonrpc": "2.0", "result": 100}),
        json!({"jsonrpc": "2.0", "result": "0x5"}),
    ] {
        let (id, _) = rpc(&step);
        step = plan.advance(&host, reply(id, &answer)).unwrap();
    }
    refused_with(&step, PRIOR_WRITE_UNRESOLVED);
    assert_eq!(store(&host).read(&scope).unwrap(), Some(marker));
    assert_eq!(plan.signatures_made(), 0);
    assert!(!host.live.is_live(&scope));
}

#[test]
fn a_stranded_or_unreadable_scope_is_refused_without_a_read() {
    let (host, line) = (Host::new(), line());
    let scope = scope(&host, &line);
    let relay = MaturityRecord::Submitting(Claim::Unsigned {
        route: Some(Route::Relay),
        write_once_slots: None,
    });
    store(&host).write(&scope, Some(&relay)).unwrap();
    let mut plan = reviewed(&host, &host, &line);
    let step = plan.advance(&host, StepReply::Confirm).unwrap();
    refused_with(&step, PRIOR_WRITE_STRANDED);

    let host = Host::new();
    host.storage
        .values
        .borrow_mut()
        .insert(MATURITY_FILE.into(), b"[7]".to_vec());
    let mut plan = reviewed(&host, &host, &line);
    let step = plan.advance(&host, StepReply::Confirm).unwrap();
    refused_with(&step, PRIOR_WRITE_STRANDED);
}

#[test]
fn a_submitted_prior_write_is_followed_to_its_receipt_and_recorded() {
    let (host, line) = (Host::new(), line());
    let scope = scope(&host, &line);
    let prior = Felt::from(0x5afeu32);
    let pending = MaturityRecord::Submitted {
        transaction_hash: prior,
        accepted_block: None,
    };
    let accepted = json!({"finality_status": "ACCEPTED_ON_L2", "execution_status": "SUCCEEDED"});
    store(&host).write(&scope, Some(&pending)).unwrap();
    let mut plan = reviewed(&host, &host, &line);
    let step = plan.advance(&host, StepReply::Confirm).unwrap();
    let step = plan
        .advance(&host, ok(rpc(&step).0, accepted.clone()))
        .unwrap();
    let receipt = json!({"execution_status": "SUCCEEDED", "block_number": 50});
    let step = plan
        .advance(&host, ok(rpc(&step).0, receipt.clone()))
        .unwrap();
    assert_eq!(method(&step), "starknet_blockNumber");
    let recorded = MaturityRecord::Submitted {
        transaction_hash: prior,
        accepted_block: Some(50),
    };
    assert_eq!(store(&host).read(&scope).unwrap(), Some(recorded));
    assert_eq!(plan.prior_accepted_block(), Some(50));
    plan.close();

    // A newer write replaced the record during the receipt wait: fail closed (mc-wallet #474).
    let newer = MaturityRecord::Submitted {
        transaction_hash: Felt::from(0x789u32),
        accepted_block: None,
    };
    store(&host).write(&scope, Some(&pending)).unwrap();
    let mut plan = reviewed(&host, &host, &line);
    let step = plan.advance(&host, StepReply::Confirm).unwrap();
    let step = plan
        .advance(&host, ok(rpc(&step).0, accepted.clone()))
        .unwrap();
    store(&host).write(&scope, Some(&newer)).unwrap();
    let step = plan.advance(&host, ok(rpc(&step).0, receipt)).unwrap();
    refused_with(&step, PRIOR_WRITE_UNRESOLVED);
    assert_eq!(store(&host).read(&scope).unwrap(), Some(newer));

    // A reverted prior write is released, and the plan refuses with the generic line.
    store(&host).write(&scope, Some(&pending)).unwrap();
    let mut plan = reviewed(&host, &host, &line);
    let step = plan.advance(&host, StepReply::Confirm).unwrap();
    let step = plan.advance(&host, ok(rpc(&step).0, accepted)).unwrap();
    let reverted = json!({"execution_status": "REVERTED", "block_number": 50});
    let step = plan.advance(&host, ok(rpc(&step).0, reverted)).unwrap();
    refused_with(&step, SERVICE_UNAVAILABLE);
    assert_eq!(store(&host).read(&scope).unwrap(), None);
    assert_eq!(plan.signatures_made(), 0);

    // One that never confirms keeps its record and the may-still-be-in-progress refusal.
    store(&host).write(&scope, Some(&pending)).unwrap();
    let mut plan = reviewed(&host, &host, &line);
    let step = plan.advance(&host, StepReply::Confirm).unwrap();
    let step = plan
        .advance(
            &host,
            ok(rpc(&step).0, json!({"finality_status": "REJECTED"})),
        )
        .unwrap();
    refused_with(&step, PRIOR_WRITE_UNRESOLVED);
    assert_eq!(store(&host).read(&scope).unwrap(), Some(pending));
}

#[test]
fn the_wait_fails_with_its_budget_on_the_monotonic_clock() {
    let lapsed =
        "strk20 services unavailable: waiting for pool maturity did not finish within 300 s";
    for boot_change in [false, true] {
        let (host, line) = (Host::new(), line());
        let floor = MaturityRecord::Released {
            accepted_block: 999_995,
        };
        store(&host)
            .write(&scope(&host, &line), Some(&floor))
            .unwrap();
        let mut plan = reviewed(&host, &host, &line);
        let step = plan.advance(&host, StepReply::Confirm).unwrap();
        // Not yet past the floor: the wait pauses.
        let step = plan
            .advance(&host, ok(rpc(&step).0, json!(1_000_000)))
            .unwrap();
        assert_eq!(
            step,
            SendStep::Wait {
                delay_ms: MATURITY.poll_pause_ms
            }
        );
        if boot_change {
            *host.clock.boot.borrow_mut() = "boot-2".into();
        } else {
            host.clock.ms.set(host.clock.ms.get() + MATURITY.budget_ms);
        }
        let step = plan.advance(&host, StepReply::WaitElapsed).unwrap();
        refused_with(&step, lapsed);
        assert!(!host.live.is_live(&scope(&host, &line)));
    }
}

/// A wallet that lends no maturity store: a proof-bearing plan refuses at `Confirm`.
struct NoStore<'a>(&'a Host);

impl PlanHost for NoStore<'_> {
    fn session_current(&self) -> bool {
        self.0.session_current()
    }
    fn sign(&self, hash: &Felt, renew: bool) -> Result<StarkSignature, SignRefusal> {
        self.0.sign(hash, renew)
    }
    fn record_pending(&self, record: PendingRecord) -> plan::PendingRow {
        self.0.record_pending(record)
    }
    fn record_allowances(&self, hash: &Felt, changes: &[AllowanceChange]) {
        self.0.record_allowances(hash, changes);
    }
    fn observe(&self, hash: &Felt, observation: Observation) -> Option<TxStatus> {
        self.0.observe(hash, observation)
    }
    fn explorer_url(&self, hash: &str) -> Option<String> {
        self.0.explorer_url(hash)
    }
}

#[test]
fn a_wallet_without_a_maturity_store_cannot_send_a_proof() {
    let (host, line) = (Host::new(), line());
    let wallet = NoStore(&host);
    assert!(wallet.maturity().is_none());
    let mut plan = reviewed(&wallet, &host, &line);
    let step = plan.advance(&wallet, StepReply::Confirm).unwrap();
    refused_with(&step, SERVICE_UNAVAILABLE);
}
