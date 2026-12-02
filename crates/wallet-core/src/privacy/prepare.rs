//! `ProofPreparation`: the extension's rules around one proof (`official-sdk-preparation.ts`,
//! `prepareWith` and `prepareOnce`), wrapping `ProofJob` as a sans-IO plan. One round is:
//!
//! 1. the maturity wait (`send::maturity_wait`), which picks the proving block, and at each
//!    candidate block the historical-state reads its flow needs (`readiness`); a block that is not
//!    ready is polled past, never refused;
//! 2. the flow's last check before a submittable proof exists (`beforeProof`): the preparation
//!    stops at `PrepareStep::Gate` and the host runs it. A simulation skips it, as it makes no
//!    proof;
//! 3. the proof job at that block (`ProofJob`: discovery, compile, nonce, signature, prove). A job
//!    resuming a held multisig request still runs step 1's wait, to reconcile the scope's journal,
//!    but proves at the held block, and is expired once a prior write landed at or past it.
//!
//! A round that ends throttled (a discovery or prover rate limit, a node's `-32005` on the pool
//! nonce or the chain tip; `isRetryableStrk20ServiceError`) is run again from step 1 after
//! `attempt × 1 s`, up to `PrepareInputs::rounds` in all (`MAX_SERVICE_ATTEMPTS`); anything else
//! ends the preparation. Each wait has its budget (`STRK20_WAIT_BUDGETS`): the maturity wait's
//! own, then `proof_request_ms` from the job's start to its first prove request, then
//! `proving_ms` from there to the proof. A simulation's result is its call alone: it carries no
//! proof, so it cannot be submitted (the extension blanks the proof).
//!
//! The scope claim. The extension runs `prepare` inside `submitAccepted`'s per-scope turn, so no
//! other write on the scope lands between the proof's block and the broadcast. A preparation that
//! will be submitted takes the scope's `LiveClaim` before it starts and hands it back with the
//! proof, for `send::plan::Plan::with_scope_claim`. One that will not (a simulation, a dapp's
//! prepared call) runs without one, and resolves a `submitting` record as owned when another send
//! holds the scope (`liveSends.has`).
//!
//! Host contract, beyond `ProofStep`'s. Every reply is checked against the current wait's budget
//! first, but the core cannot interrupt a request in flight: the host aborts an outstanding
//! request at `deadline_ms` and replies `TransportFailure`, which then ends the preparation with
//! the lapsed budget, as the extension's race does.
//!
//! Deliberate differences from the extension. A throttled RPC transport (the extension's
//! `RpcRefusedError`, an HTTP 429 from the node) is not retried: the host reports it as a
//! `TransportFailure`, which carries no status, and the core never guesses. With no `Retry-After`
//! on any reply the core reads, the pause is always `attempt × 1 s`. A throttled read inside the
//! flow's gate is the flow's to retry. A phase budget is measured on the host's monotonic clock,
//! and a boot change ends it, as the maturity wait's does.

use std::fmt;

use super::config::Route;
use super::entropy::{Entropy, OsEntropy};
use super::held::{HeldProof, RedactedHeldProof};
use super::job::{ProofHost, ProofInputs, ProofJob, ProofStep};
use super::proof::{CallAndProof, ProofRefusal, ReviewedAction};
use super::readiness::{HistoricalState, Readiness};
use crate::catalog::NetworkInfo;
use crate::host::ClockReading;
use crate::send::calls::Call;
use crate::send::maturity::{LiveClaim, MaturityHost, MaturityRefusal, MaturityScope};
use crate::send::maturity_wait::{MaturityRead, MaturityWait};
use crate::send::proof_invoke::Maturity;
use crate::Felt;

/// The wallet behind a preparation: a proof job's host, plus the maturity store, live sends and
/// monotonic clock (`send::maturity::MaturityHost`).
pub trait PrepareHost: ProofHost {
    /// `None` refuses the preparation (`MaturityRefusal::ServiceUnavailable`).
    fn maturity(&self) -> Option<MaturityHost<'_>>;
}

/// What one preparation needs. Its `Debug` is the job's (no amounts or recipients).
#[derive(Clone)]
pub struct PrepareInputs {
    /// The proof job's inputs; its `proving_block` is replaced by the one the maturity wait
    /// picks.
    pub job: ProofInputs,
    pub maturity: Maturity,
    /// From the job's start to its first prove request (`STRK20_WAIT_BUDGETS.proofRequest`).
    pub proof_request_ms: u64,
    /// From the first prove request to the proof (`STRK20_WAIT_BUDGETS.proving`).
    pub proving_ms: u64,
    /// Rounds in all, the first included (`MAX_SERVICE_ATTEMPTS`); at least one is run.
    pub rounds: u32,
    /// What the candidate block must show; `None` derives it from the actions
    /// (`HistoricalState::for_actions`).
    pub historical: Option<HistoricalState>,
    /// A review's dry run: no gate, and no proof in the result.
    pub simulate: bool,
}

impl fmt::Debug for PrepareInputs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrepareInputs")
            .field("job", &self.job)
            .field("maturity", &self.maturity)
            .field("proof_request_ms", &self.proof_request_ms)
            .field("proving_ms", &self.proving_ms)
            .field("rounds", &self.rounds)
            .field("historical", &self.historical)
            .field("simulate", &self.simulate)
            .finish()
    }
}

/// The fixed progress vocabulary a preparation reports (`STRK20_PHASES`, the ones it owns).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    WaitingForPoolMaturity,
    BuildingProofRequest,
    Proving,
}

/// Where a preparation is: its phase, and which of its rounds (from 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub phase: Phase,
    pub attempt: u32,
    pub attempts: u32,
}

/// Why a preparation ended. Every variant is a fixed reason; nothing a service said is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrepareRefusal {
    /// The scope could not be named, or the claim belongs to another scope or registry.
    InvalidScope,
    /// The maturity wait refused (its budget included).
    Maturity(MaturityRefusal),
    /// `phase` ran past its budget (`strk20WaitExceeded`).
    WaitExceeded { phase: Phase, budget_ms: u64 },
    /// The proof job refused; `Throttled` and a discovery `RateLimited` only once the rounds are
    /// spent.
    Proof(ProofRefusal),
}

/// A proof ready to submit, with the block it proves at and the scope claim it was prepared
/// under (hand both to `Plan::with_scope_claim`; dropping the claim frees the scope).
pub struct Prepared {
    pub proof: CallAndProof,
    pub proving_block: u64,
    pub claim: Option<LiveClaim>,
}

impl fmt::Debug for Prepared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Prepared")
            .field("proving_block", &self.proving_block)
            .field("claimed", &self.claim.is_some())
            .finish_non_exhaustive()
    }
}

/// A terminal handoff. Keep this value alive until the held request is durable.
pub struct HeldPreparation {
    pub held: HeldProof,
    pub(super) claim: Option<LiveClaim>,
}

impl fmt::Debug for HeldPreparation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeldPreparation")
            .field("held", &self.held)
            .field("claimed", &self.claim.is_some())
            .finish()
    }
}

/// The next thing the host must do for a preparation.
#[derive(Debug)]
pub enum PrepareStep {
    /// A `ProofStep::Post`, `Rpc` or `Wait`, replied to as that step says.
    Request(ProofStep),
    /// Run the flow's `beforeProof` check now, then call `gate_passed`; on its refusal, `close`
    /// the preparation and report the flow's own reason.
    Gate,
    Proved(Prepared),
    /// A simulation's `apply_actions` call; it carries no proof.
    Simulated {
        call: Call,
    },
    /// A multisig's request, held for its co-owners (`ProofStep::Held`).
    Held(HeldPreparation),
    /// A resumed request past the pool's window (`ProofStep::Expired`).
    Expired,
    Failed {
        refusal: PrepareRefusal,
    },
}

/// What the preparation is waiting on.
pub(super) enum Stage {
    Fresh,
    /// The maturity wait's read `id` is out, or (`None`) its pause.
    Maturity {
        wait: MaturityWait,
        read: Option<(u64, MaturityRead)>,
    },
    /// Readiness read `id` at the wait's `Ready` block is out.
    Ready {
        wait: MaturityWait,
        readiness: Readiness,
        block: u64,
        id: u64,
    },
    /// The host is running the flow's gate.
    Gate,
    /// The job is running in `phase`, which started at `started`.
    Job {
        phase: Phase,
        started: ClockReading,
    },
    /// The pause between rounds.
    Pausing,
    Closed,
}

/// One proof's preparation. Closed on lock, backgrounding, or a scope change; a new proof means a
/// new preparation.
pub struct ProofPreparation<E: Entropy = OsEntropy> {
    pub(super) network: NetworkInfo,
    pub(super) inputs: PrepareInputs,
    pub(super) scope: MaturityScope,
    pub(super) claim: Option<LiveClaim>,
    pub(super) resume: Option<(RedactedHeldProof, Felt)>,
    pub(super) historical: Option<HistoricalState>,
    pub(super) bind_relay_invoke: bool,
    /// The current round's job, built before it is needed so a route it refuses ends the
    /// preparation at once; `None` while a finished job's entropy is being carried over.
    pub(super) job: Option<ProofJob<E>>,
    pub(super) stage: Stage,
    pub(super) round: u32,
    pub(super) next_id: u64,
}

impl ProofPreparation<OsEntropy> {
    /// A preparation on `network` for `inputs`, drawing randomness from the OS CSPRNG. See
    /// [`ProofPreparation::with_entropy`].
    pub fn new(
        network: &NetworkInfo,
        inputs: PrepareInputs,
        claim: Option<LiveClaim>,
    ) -> Result<Self, PrepareRefusal> {
        Self::with_entropy(network, inputs, claim, OsEntropy)
    }
}

impl<E: Entropy> ProofPreparation<E> {
    /// THE TEST SEAM, as `ProofJob::with_entropy`: a wallet never calls it.
    ///
    /// Refused before any request: a route the job refuses (`Proof(InvalidRoute)`); a shadow
    /// invoke on a network with no anonymizer (`Proof(InvalidRoute)`, the extension's
    /// service-unavailable before discovery); a scope that cannot be named, or a `claim` on
    /// another scope (`InvalidScope`).
    pub fn with_entropy(
        network: &NetworkInfo,
        mut inputs: PrepareInputs,
        claim: Option<LiveClaim>,
        entropy: E,
    ) -> Result<Self, PrepareRefusal> {
        inputs.rounds = inputs.rounds.max(1);
        let shadow =
            |action: &ReviewedAction| matches!(action, ReviewedAction::ShadowInvoke { .. });
        if inputs.job.anonymizer.is_none() && inputs.job.actions.iter().any(shadow) {
            return Err(PrepareRefusal::Proof(ProofRefusal::InvalidRoute));
        }
        let Route { pool, .. } = inputs.job.route;
        let scope = MaturityScope::of(network.network, &inputs.job.account, pool)
            .ok_or(PrepareRefusal::InvalidScope)?;
        if claim.as_ref().is_some_and(|claim| !claim.is_for(&scope)) {
            return Err(PrepareRefusal::InvalidScope);
        }
        let job = ProofJob::with_entropy(network, inputs.job.clone(), entropy)
            .map_err(PrepareRefusal::Proof)?;
        let historical = HistoricalState::for_actions(inputs.historical, &inputs.job.actions);
        Ok(Self {
            network: network.clone(),
            inputs,
            scope,
            claim,
            resume: None,
            historical,
            bind_relay_invoke: false,
            job: Some(job),
            stage: Stage::Fresh,
            round: 1,
            next_id: 0,
        })
    }

    /// Require the proof output to carry the exact invoke signed by this preparation.
    /// The wallet enables this on its relay invoke route.
    pub fn require_relay_invoke_binding(mut self) -> Self {
        self.bind_relay_invoke = true;
        self
    }

    /// This new preparation resumes `held` after reconciling the maturity journal. It runs the
    /// gate and proves the held request at its own block. A preparation already started is
    /// closed instead.
    pub fn resumed(mut self, held: RedactedHeldProof, marker: Felt) -> Self {
        match self.stage {
            Stage::Fresh => {
                self.job = self.job.take().map(|job| job.resumed(held.clone(), marker));
                self.resume = Some((held, marker));
            }
            _ => self.close(),
        }
        self
    }

    /// Where the preparation is, `None` before it starts and once it has ended. The phase only
    /// ever names one of [`Phase`]'s labels.
    pub fn progress(&self) -> Option<Progress> {
        let phase = match &self.stage {
            Stage::Maturity { .. } | Stage::Ready { .. } => Phase::WaitingForPoolMaturity,
            Stage::Job { phase, .. } => *phase,
            Stage::Gate | Stage::Pausing => Phase::BuildingProofRequest,
            Stage::Fresh | Stage::Closed => return None,
        };
        Some(Progress {
            phase,
            attempt: self.round,
            attempts: self.inputs.rounds,
        })
    }

    /// When the current wait's budget lapses, on the host's monotonic clock: abort the request
    /// then outstanding and reply `TransportFailure`. `None` while no budget runs (the gate, a
    /// pause between rounds).
    pub fn deadline_ms(&self) -> Option<u64> {
        match &self.stage {
            Stage::Maturity { wait, .. } | Stage::Ready { wait, .. } => Some(wait.deadline_ms()),
            Stage::Job { phase, started } => {
                Some(started.monotonic_ms.saturating_add(self.budget_ms(*phase)))
            }
            _ => None,
        }
    }

    pub(super) fn budget_ms(&self, phase: Phase) -> u64 {
        match phase {
            Phase::Proving => self.inputs.proving_ms,
            _ => self.inputs.proof_request_ms,
        }
    }

    /// Stops the preparation, its wait and its job, and frees its claim. Idempotent.
    pub fn close(&mut self) {
        self.stage = Stage::Closed;
        self.claim = None;
        if let Some(job) = self.job.as_mut() {
            job.close();
        }
    }

    /// The selected proving block while the wallet is running the pre-proof gate.
    pub fn gate_block(&self) -> Option<u64> {
        matches!(self.stage, Stage::Gate).then_some(self.inputs.job.proving_block)
    }

    pub(super) fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }
}

#[cfg(test)]
#[path = "prepare_tests.rs"]
mod tests;
