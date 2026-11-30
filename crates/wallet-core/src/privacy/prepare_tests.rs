//! `ProofPreparation` over a scripted host: the round in order, readiness polled past, throttled
//! rounds, the budgets, simulation, and the scope claim. The proof job's own steps are
//! `job_tests.rs`'s, reused here.

use std::cell::Cell;
use std::sync::Arc;

use super::*;
use crate::host::testing::Memory;
use crate::host::Clock;
use crate::privacy::job::tests::{
    http, id, inputs, network, pool, proved, send, Host, Zeros, ACCOUNT, NOW, NO_CHANNELS, STRK,
};
use crate::privacy::job::ProofPurpose;
use crate::privacy::plan::PrivacyHost;
use crate::privacy::proof::CollectPolicy;
use crate::privacy::types::{PrivacyError, PrivacyFailure, PrivacyReply};
use crate::send::maturity::LiveSends;
use crate::send::types::SignRefusal;
use crate::{felt, NetworkId, SecretFelt, StarkSignature};

const MATURITY: Maturity = Maturity {
    depth: 10,
    max_polls: 2,
    poll_pause_ms: 1_000,
    status_reads: 3,
    status_pause_ms: 250,
    budget_ms: 300_000,
};

struct TestClock(Cell<u64>);

impl Clock for TestClock {
    fn monotonic_ms(&self) -> u64 {
        self.0.get()
    }
    fn boot_id(&self) -> String {
        "boot".into()
    }
}

struct Prep {
    job: Host,
    storage: Memory,
    live: Arc<LiveSends>,
    clock: TestClock,
}

impl Prep {
    fn new() -> Self {
        Self {
            job: Host::new(),
            storage: Memory::default(),
            live: Arc::default(),
            clock: TestClock(Cell::new(1_000)),
        }
    }
    fn tick(&self, ms: u64) {
        self.clock.0.set(self.clock.0.get() + ms);
    }
}

impl PrivacyHost for Prep {
    fn viewing_key(&self, chain_id: &str, pool_address: &str) -> Option<SecretFelt> {
        self.job.viewing_key(chain_id, pool_address)
    }
}

impl ProofHost for Prep {
    fn sign(&self, hash: &Felt) -> Result<StarkSignature, SignRefusal> {
        self.job.sign(hash)
    }
}

impl PrepareHost for Prep {
    fn maturity(&self) -> Option<MaturityHost<'_>> {
        Some(MaturityHost {
            storage: &self.storage,
            live: &self.live,
            clock: &self.clock,
        })
    }
}

fn scope() -> MaturityScope {
    MaturityScope::of(NetworkId::Mainnet, &ACCOUNT, pool()).unwrap()
}

fn prep_inputs(actions: Vec<ReviewedAction>) -> PrepareInputs {
    PrepareInputs {
        job: inputs(actions),
        maturity: MATURITY,
        proof_request_ms: 120_000,
        proving_ms: 180_000,
        rounds: 3,
        historical: None,
        simulate: false,
    }
}

fn preparation(inputs: PrepareInputs, claim: Option<LiveClaim>) -> ProofPreparation<Zeros> {
    ProofPreparation::with_entropy(&network(), inputs, claim, Zeros).unwrap()
}

fn rpc(id: u64, result: &str) -> PrivacyReply {
    PrivacyReply::Rpc {
        id,
        body: format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#),
        now_ms: NOW,
    }
}

fn request(step: &PrepareStep) -> &ProofStep {
    match step {
        PrepareStep::Request(step) => step,
        other => panic!("no request: {other:?}"),
    }
}

/// The read's id, after checking its purpose and that its body names `method`.
fn read(step: &PrepareStep, purpose: ProofPurpose, method: &str) -> u64 {
    let ProofStep::Rpc {
        id,
        body,
        purpose: got,
    } = request(step)
    else {
        panic!("not a read: {step:?}");
    };
    assert_eq!(*got, purpose, "{body}");
    assert!(body.contains(method), "{body}");
    *id
}

fn body(step: &PrepareStep) -> &str {
    match request(step) {
        ProofStep::Rpc { body, .. } => body,
        other => panic!("not a read: {other:?}"),
    }
}

fn pause(step: &PrepareStep) -> u64 {
    match request(step) {
        ProofStep::Wait { delay_ms } => *delay_ms,
        other => panic!("not a pause: {other:?}"),
    }
}

fn refusal(step: PrepareStep) -> PrepareRefusal {
    match step {
        PrepareStep::Failed { refusal } => refusal,
        other => panic!("not failed: {other:?}"),
    }
}

/// Answers the outstanding tip read with `7010` (block 7000).
fn tip(prep: &mut ProofPreparation<Zeros>, host: &Prep, step: &PrepareStep) -> PrepareStep {
    let id = read(step, ProofPurpose::Maturity, "starknet_blockNumber");
    prep.advance(host, rpc(id, "7010")).unwrap()
}

/// From `Start` to what follows the first tip read.
fn to_gate(prep: &mut ProofPreparation<Zeros>, host: &Prep) -> PrepareStep {
    let first = prep
        .advance(host, PrivacyReply::Start { now_ms: NOW })
        .unwrap();
    tip(prep, host, &first)
}

/// From the gate through discovery and the nonce to the first prove request.
fn to_prove(prep: &mut ProofPreparation<Zeros>, host: &Prep) -> PrepareStep {
    let outgoing = prep.gate_passed(host).unwrap();
    let nonce = prep
        .advance(host, http(id(request(&outgoing)), 200, NO_CHANNELS))
        .unwrap();
    let id = read(&nonce, ProofPurpose::PoolNonce, "starknet_getNonce");
    prep.advance(host, rpc(id, r#""0x2a""#)).unwrap()
}

fn is_gate(step: &PrepareStep) -> bool {
    matches!(step, PrepareStep::Gate)
}

#[test]
fn a_registration_waits_checks_its_class_gates_then_proves() {
    let host = Prep::new();
    let mut prep = preparation(
        PrepareInputs {
            historical: Some(HistoricalState::Registration),
            ..prep_inputs(vec![ReviewedAction::Register])
        },
        host.live.claim(&scope()),
    );
    assert_eq!(prep.progress(), None);
    assert_eq!(
        prep.gate_passed(&host).unwrap_err(),
        PrivacyError::OutOfOrder
    );

    let mut prep = preparation(
        PrepareInputs {
            historical: Some(HistoricalState::Registration),
            ..prep_inputs(vec![ReviewedAction::Register])
        },
        host.live.claim(&scope()),
    );
    let first = prep
        .advance(&host, PrivacyReply::Start { now_ms: NOW })
        .unwrap();
    let progress = prep.progress().unwrap();
    assert_eq!(
        (progress.phase, progress.attempt, progress.attempts),
        (Phase::WaitingForPoolMaturity, 1, 3)
    );
    assert_eq!(prep.deadline_ms(), Some(1_000 + 300_000));
    let class = tip(&mut prep, &host, &first);
    let id = read(&class, ProofPurpose::Readiness, "starknet_getClassHashAt");
    assert!(
        body(&class).contains(r#""block_id":{"block_number":7000}"#),
        "{}",
        body(&class)
    );
    let gate = prep.advance(&host, rpc(id, r#""0x1""#)).unwrap();
    assert!(is_gate(&gate), "{gate:?}");
    assert_eq!(prep.deadline_ms(), None);

    let prove = to_prove(&mut prep, &host);
    assert!(matches!(
        request(&prove),
        ProofStep::Post {
            purpose: ProofPurpose::Prove,
            ..
        }
    ));
    assert_eq!(prep.progress().unwrap().phase, Phase::Proving);
    let proved = prep
        .advance(&host, http(self::id(request(&prove)), 200, &proved(NOW)))
        .unwrap();
    let PrepareStep::Proved(prepared) = proved else {
        panic!("{proved:?}");
    };
    assert_eq!(prepared.proving_block, 7000);
    assert!(host.live.is_live(&scope()), "the claim is handed on");
    drop(prepared);
    assert!(!host.live.is_live(&scope()));
    assert_eq!(
        prep.advance(&host, PrivacyReply::Start { now_ms: NOW })
            .unwrap_err(),
        PrivacyError::PlanClosed
    );
}

fn deposit(amount: u64) -> ReviewedAction {
    ReviewedAction::Deposit {
        token: STRK,
        amount: Felt::from(amount),
        recipient: None,
    }
}

#[test]
fn a_block_whose_deposits_are_not_visible_is_polled_past() {
    let host = Prep::new();
    // Deposits are checked by default, summed per token: 5 + 6 needs 11.
    let mut prep = preparation(prep_inputs(vec![deposit(5), deposit(6)]), None);
    let balance = to_gate(&mut prep, &host);
    let id = read(&balance, ProofPurpose::Readiness, "starknet_call");
    for part in [
        felt::canonical(&STRK),
        felt::canonical(&ACCOUNT),
        r#""block_number":7000"#.into(),
    ] {
        assert!(body(&balance).contains(&part), "{}", body(&balance));
    }
    // Short by one: not ready, so the tip is read again after the poll pause.
    let wait = prep.advance(&host, rpc(id, r#"["0xa","0x0"]"#)).unwrap();
    assert_eq!(pause(&wait), 1_000);
    let next = prep
        .advance(&host, PrivacyReply::WaitElapsed { now_ms: NOW })
        .unwrap();
    let balance = tip(&mut prep, &host, &next);
    let id = read(&balance, ProofPurpose::Readiness, "starknet_call");
    // A failed read is not ready either; then the polls are spent (`max_polls` 2: three reads).
    let wait = prep
        .advance(&host, PrivacyReply::TransportFailure { id, now_ms: NOW })
        .unwrap();
    pause(&wait);
    let next = prep
        .advance(&host, PrivacyReply::WaitElapsed { now_ms: NOW })
        .unwrap();
    let balance = tip(&mut prep, &host, &next);
    let id = read(&balance, ProofPurpose::Readiness, "starknet_call");
    let failed = prep.advance(&host, rpc(id, r#"["0x5"]"#)).unwrap();
    assert_eq!(
        refusal(failed),
        PrepareRefusal::Maturity(MaturityRefusal::ServiceUnavailable)
    );

    // Enough at the block: on to the gate.
    let mut prep = preparation(prep_inputs(vec![deposit(5), deposit(6)]), None);
    let balance = to_gate(&mut prep, &host);
    let id = read(&balance, ProofPurpose::Readiness, "starknet_call");
    let gate = prep.advance(&host, rpc(id, r#"["0xb","0x0"]"#)).unwrap();
    assert!(is_gate(&gate), "{gate:?}");
}

#[test]
fn a_throttled_round_runs_again_from_the_wait_until_the_rounds_are_spent() {
    let host = Prep::new();
    let mut prep = preparation(prep_inputs(vec![ReviewedAction::Register]), None);
    // Round 1: the node throttles the tip read.
    let first = prep
        .advance(&host, PrivacyReply::Start { now_ms: NOW })
        .unwrap();
    let id = read(&first, ProofPurpose::Maturity, "starknet_blockNumber");
    let throttled = PrivacyReply::Rpc {
        id,
        body: format!(
            r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32005,"message":"busy"}}}}"#
        ),
        now_ms: NOW,
    };
    assert_eq!(pause(&prep.advance(&host, throttled).unwrap()), 1_000);

    // Round 2: discovery is rate limited.
    let next = prep
        .advance(&host, PrivacyReply::WaitElapsed { now_ms: NOW })
        .unwrap();
    assert!(is_gate(&tip(&mut prep, &host, &next)));
    assert_eq!(prep.progress().unwrap().attempt, 2);
    let outgoing = prep.gate_passed(&host).unwrap();
    let wait = prep
        .advance(
            &host,
            http(self::id(request(&outgoing)), 429, "Too Many Requests"),
        )
        .unwrap();
    assert_eq!(pause(&wait), 2_000);

    // Round 3: the prover says 429, and no rounds are left.
    let next = prep
        .advance(&host, PrivacyReply::WaitElapsed { now_ms: NOW })
        .unwrap();
    assert!(is_gate(&tip(&mut prep, &host, &next)));
    let prove = to_prove(&mut prep, &host);
    let failed = prep
        .advance(&host, http(self::id(request(&prove)), 429, ""))
        .unwrap();
    assert_eq!(
        refusal(failed),
        PrepareRefusal::Proof(ProofRefusal::Throttled)
    );
}

#[test]
fn any_other_failure_ends_the_preparation_at_once() {
    let host = Prep::new();
    let mut prep = preparation(prep_inputs(vec![ReviewedAction::Register]), None);
    assert!(is_gate(&to_gate(&mut prep, &host)));
    let outgoing = prep.gate_passed(&host).unwrap();
    let failed = prep
        .advance(&host, http(id(request(&outgoing)), 500, "oops"))
        .unwrap();
    assert_eq!(
        refusal(failed),
        PrepareRefusal::Proof(ProofRefusal::Discovery(PrivacyFailure::ServiceUnavailable))
    );
}

#[test]
fn each_wait_ends_at_its_budget() {
    let host = Prep::new();
    // The maturity wait's own budget.
    let mut prep = preparation(prep_inputs(vec![ReviewedAction::Register]), None);
    let first = prep
        .advance(&host, PrivacyReply::Start { now_ms: NOW })
        .unwrap();
    host.tick(300_000);
    let id = read(&first, ProofPurpose::Maturity, "starknet_blockNumber");
    let throttled = PrivacyReply::Rpc {
        id,
        body: format!(
            r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32005,"message":"busy"}}}}"#
        ),
        now_ms: NOW,
    };
    let failed = prep.advance(&host, throttled).unwrap();
    assert!(matches!(
        refusal(failed),
        PrepareRefusal::Maturity(MaturityRefusal::WaitExceeded { .. })
    ));

    // Building the request: from the gate to the first prove request. The host aborts the
    // outstanding request at the deadline.
    let mut prep = preparation(prep_inputs(vec![ReviewedAction::Register]), None);
    assert!(is_gate(&to_gate(&mut prep, &host)));
    let outgoing = prep.gate_passed(&host).unwrap();
    assert_eq!(prep.deadline_ms(), Some(host.clock.0.get() + 120_000));
    host.tick(120_000);
    let aborted = PrivacyReply::TransportFailure {
        id: self::id(request(&outgoing)),
        now_ms: NOW,
    };
    assert_eq!(
        refusal(prep.advance(&host, aborted).unwrap()),
        PrepareRefusal::WaitExceeded {
            phase: Phase::BuildingProofRequest,
            budget_ms: 120_000
        }
    );

    // Proving has its own budget, from the first prove request.
    let mut prep = preparation(prep_inputs(vec![ReviewedAction::Register]), None);
    assert!(is_gate(&to_gate(&mut prep, &host)));
    host.tick(100_000);
    let prove = to_prove(&mut prep, &host);
    host.tick(179_999);
    let proved = prep
        .advance(&host, http(self::id(request(&prove)), 200, &proved(NOW)))
        .unwrap();
    assert!(matches!(proved, PrepareStep::Proved(_)), "{proved:?}");
}

#[test]
fn a_simulation_skips_the_gate_and_carries_no_proof() {
    let host = Prep::new();
    let mut prep = preparation(
        PrepareInputs {
            simulate: true,
            ..prep_inputs(vec![ReviewedAction::Register])
        },
        None,
    );
    let outgoing = to_gate(&mut prep, &host);
    assert!(matches!(
        request(&outgoing),
        ProofStep::Post {
            purpose: ProofPurpose::OutgoingState,
            ..
        }
    ));
    let nonce = prep
        .advance(&host, http(id(request(&outgoing)), 200, NO_CHANNELS))
        .unwrap();
    let id = read(&nonce, ProofPurpose::PoolNonce, "starknet_getNonce");
    let prove = prep.advance(&host, rpc(id, r#""0x2a""#)).unwrap();
    let done = prep
        .advance(&host, http(self::id(request(&prove)), 200, &proved(NOW)))
        .unwrap();
    let PrepareStep::Simulated { call } = done else {
        panic!("{done:?}");
    };
    assert_eq!(call.contract_address, pool());
}

#[test]
fn the_claim_must_be_the_scopes_and_is_freed_on_close() {
    let host = Prep::new();
    let other = MaturityScope::of(NetworkId::Mainnet, &Felt::from(0xabcu64), pool()).unwrap();
    let refused = ProofPreparation::with_entropy(
        &network(),
        prep_inputs(send()),
        host.live.claim(&other),
        Zeros,
    );
    assert_eq!(refused.err(), Some(PrepareRefusal::InvalidScope));

    let other_host = Prep::new();
    let mut prep = preparation(prep_inputs(send()), other_host.live.claim(&scope()));
    let failed = prep
        .advance(&host, PrivacyReply::Start { now_ms: NOW })
        .unwrap();
    assert_eq!(refusal(failed), PrepareRefusal::InvalidScope);
    assert!(!other_host.live.is_live(&scope()));

    let mut prep = preparation(prep_inputs(send()), host.live.claim(&scope()));
    assert!(host.live.is_live(&scope()));
    prep.close();
    assert!(!host.live.is_live(&scope()));
}

#[test]
fn a_shadow_invoke_needs_an_anonymizer_before_any_request() {
    let shadow = ReviewedAction::ShadowInvoke {
        dapp_name: Felt::ONE,
        nonce: Felt::ZERO,
        calls: Vec::new(),
        collect: CollectPolicy::All,
    };
    let refused =
        ProofPreparation::with_entropy(&network(), prep_inputs(vec![shadow]), None, Zeros);
    assert_eq!(
        refused.err(),
        Some(PrepareRefusal::Proof(ProofRefusal::InvalidRoute))
    );
}
