//! A proof-bearing batch inside a plan: the extension's `submitAccepted` around `submitPrepared`.
//!
//! At `Confirm` the plan claims its scope (`LiveSends::claim`, the extension's per-scope queue
//! and `liveSends`), then runs the proving-block wait (`maturity_wait::MaturityWait`: resolve a
//! `submitting` record, follow a submitted prior write to its receipt, poll the tip, all inside
//! `Maturity::budget_ms` on the host's monotonic clock). The submit's reads follow as for any
//! batch. Just before the signed write leaves, the plan journals it (`submitting` with its hash,
//! sender and nonce); an accepted write is recorded `submitted`; a determinate node refusal
//! restores the record read before the journal; an indeterminate answer keeps the journal. The
//! claim ends with the write's answer, or when the plan closes or is dropped. A plan built with
//! `with_scope_claim` sends under the claim its proof was prepared under instead of taking one.
//!
//! Two deliberate differences from the extension, each because the core sees exactly when the
//! write leaves: no unsigned `account` claim is written before the submit's reads (a failure
//! before the journal leaves the record as it was, where the extension writes the claim and a
//! later resolution clears it, dropping the record it replaced); and the receipt of the write
//! itself is not awaited inside the claim (the next proof's wait follows the `submitted` record
//! to its receipt, as the extension's does for a write whose receipt wait failed).

use super::judge::{Answer, WriteAnswer};
use super::maturity::SignedSubmission;
use super::maturity::{Claim, LiveClaim, MaturityRecord, MaturityRefusal, MaturityScope};
use super::maturity_resolve::ResolveRead;
use super::maturity_store::MaturityStore;
use super::maturity_wait::{MaturityRead, MaturityStep, MaturityWait};
use super::plan::{AfterWait, Expect, Kind, Plan, PlanHost};
use super::proof_invoke::{Proof, WaitRead};
use super::types::{RpcPurpose, SendFailure, SendFailureCode as Code, SendStep};
use crate::Felt;

/// The plan's hold on its scope, from `Confirm` to the write's answer.
pub(crate) struct ProofWork {
    wait: MaturityWait,
    claim: Option<LiveClaim>,
    /// The record read once the proving block was found: what a refused write restores.
    previous: Option<Option<MaturityRecord>>,
}

impl Plan {
    /// The proof the plan's batch carries, if it is proof-bearing.
    pub(crate) fn invoke_proof(&self) -> Option<&Proof> {
        match &self.kind {
            Kind::Invoke(invoke) => invoke.proof().map(|submission| &submission.proof),
            _ => None,
        }
    }

    /// This plan, sending under `claim`: the scope claim its proof was prepared under
    /// (`privacy::prepare`), so no other send on the scope can land between the proof's block and
    /// this write, as the extension's `submitAccepted` runs `prepare` and `broadcast` in one
    /// serialised turn. Used at `Confirm` in place of a new claim; a claim on another scope
    /// or another live-send registry refuses the send.
    pub fn with_scope_claim(mut self, claim: LiveClaim) -> Self {
        self.handed_claim = Some(claim);
        self
    }

    /// The prior write's accepted block once the wait read its receipt (the plan has recorded it
    /// in the maturity store). `None` before, or when the store already had it.
    pub fn prior_accepted_block(&self) -> Option<u64> {
        self.work.proof.as_ref()?.wait.prior_accepted_block()
    }

    /// Ends the plan's claim on its scope: the write has its answer, or the plan stopped.
    pub(super) fn release_scope(&mut self) {
        self.handed_claim = None;
        if let Some(work) = self.work.proof.as_mut() {
            work.claim = None;
        }
    }

    /// The submit went back to review (`review_raised_fee`): the plan keeps its claim on the
    /// scope, as a handed one, for the next `Confirm`.
    pub(super) fn keep_claim_for_review(&mut self) {
        if let Some(claim) = self.work.proof.take().and_then(|work| work.claim) {
            self.handed_claim = Some(claim);
        }
    }

    fn refuse_proof(&mut self, refusal: MaturityRefusal) -> SendStep {
        self.release_scope();
        match self.fail(Code::PreparationUnavailable, None) {
            SendStep::Failed { failure } => SendStep::Failed {
                failure: SendFailure {
                    detail: Some(refusal.to_string()),
                    ..failure
                },
            },
            step => step,
        }
    }

    /// Starts the claim and the wait for a proof-bearing batch; `None` for any other plan.
    pub(super) fn start_proving(&mut self, host: &dyn PlanHost) -> Option<SendStep> {
        let Kind::Invoke(invoke) = &self.kind else {
            return None;
        };
        let maturity = invoke.proof()?.maturity;
        let pool = invoke.calls.last().map(|call| call.contract_address);
        let scope = pool
            .and_then(|pool| MaturityScope::of(self.account.network, &self.account.address, pool));
        let (Some(scope), Some(m)) = (scope, host.maturity()) else {
            return Some(self.refuse_proof(MaturityRefusal::ServiceUnavailable));
        };
        let claim = match self.handed_claim.take() {
            Some(claim) if claim.is_for(&scope) && claim.is_held_by(m.live) => Some(claim),
            Some(_) => return Some(self.refuse_proof(MaturityRefusal::ServiceUnavailable)),
            None => m.live.claim(&scope),
        };
        let Some(claim) = claim else {
            return Some(self.refuse_proof(MaturityRefusal::Unresolved));
        };
        // The plan holds the claim, so no other send owns a `submitting` record.
        let (wait, step) = MaturityWait::start(&m, scope, maturity, false);
        self.work.proof = Some(Box::new(ProofWork {
            wait,
            claim: Some(claim),
            previous: None,
        }));
        Some(self.maturity_step(host, step))
    }

    /// The answer to the wait's last read.
    pub(super) fn on_proving(&mut self, host: &dyn PlanHost, answer: Option<Answer>) -> SendStep {
        self.next_maturity(host, |wait, m| wait.on_reply(m, answer))
    }

    pub(super) fn after_proving_pause(&mut self, host: &dyn PlanHost) -> SendStep {
        self.next_maturity(host, MaturityWait::after_pause)
    }

    fn next_maturity(
        &mut self,
        host: &dyn PlanHost,
        next: impl FnOnce(&mut MaturityWait, &super::maturity::MaturityHost<'_>) -> MaturityStep,
    ) -> SendStep {
        let (Some(work), Some(m)) = (self.work.proof.as_mut(), host.maturity()) else {
            return self.refuse_proof(MaturityRefusal::ServiceUnavailable);
        };
        let step = next(&mut work.wait, &m);
        self.maturity_step(host, step)
    }

    fn maturity_step(&mut self, host: &dyn PlanHost, step: MaturityStep) -> SendStep {
        match step {
            MaturityStep::Read(read) => {
                let purpose = match &read {
                    MaturityRead::Resolve(ResolveRead::Status(_))
                    | MaturityRead::Wait(WaitRead::Status(_)) => RpcPurpose::TransactionStatus,
                    MaturityRead::Resolve(ResolveRead::NonceAt { .. }) => RpcPurpose::Nonce,
                    MaturityRead::Wait(WaitRead::Receipt(_)) => RpcPurpose::TransactionReceipt,
                    MaturityRead::Resolve(_) | MaturityRead::Wait(WaitRead::BlockNumber) => {
                        RpcPurpose::AcceptedBlock
                    }
                };
                self.rpc(Expect::Proving, purpose, false, |_, id| read.body(id))
            }
            MaturityStep::Pause(delay_ms) => self.wait(delay_ms, AfterWait::Proving),
            MaturityStep::Ready(_) => self.ready(host),
            MaturityStep::Refused(refusal) => self.refuse_proof(refusal),
        }
    }

    /// The proving block is known: read the record a refused write would restore, then the
    /// submit's reads.
    fn ready(&mut self, host: &dyn PlanHost) -> SendStep {
        let (Some(work), Some(m)) = (self.work.proof.as_ref(), host.maturity()) else {
            return self.refuse_proof(MaturityRefusal::ServiceUnavailable);
        };
        match MaturityStore::new(m.storage).read(work.wait.scope()) {
            Ok(previous) => {
                if let Some(work) = self.work.proof.as_mut() {
                    work.previous = Some(previous);
                }
                self.prove_chain()
            }
            Err(error) => self.refuse_proof(error.refusal()),
        }
    }

    /// The journal (`onSigned`): persists the signed write before it leaves. `Err` is the
    /// refusal, with nothing sent. A plan without a proof journals nothing.
    pub(super) fn journal(
        &mut self,
        host: &dyn PlanHost,
        hash: &Felt,
        nonce: &Felt,
    ) -> Result<(), SendStep> {
        if self.invoke_proof().is_none() {
            return Ok(());
        }
        let claimed = self.work.proof.as_ref().filter(|work| work.claim.is_some());
        let (Some(work), Some(m)) = (claimed, host.maturity()) else {
            return Err(self.refuse_proof(MaturityRefusal::ServiceUnavailable));
        };
        let signed = MaturityRecord::Submitting(Claim::Signed(SignedSubmission {
            transaction_hash: *hash,
            sender: self.account.address,
            nonce: *nonce,
        }));
        match MaturityStore::new(m.storage).write(work.wait.scope(), Some(&signed)) {
            Ok(()) => Ok(()),
            Err(error) => Err(self.refuse_proof(error.refusal())),
        }
    }

    /// Records an invoke write's answer. A batch's allowance changes are filed once under the
    /// signed hash for any answer but a node's refusal, as the extension's
    /// `recordApproveAllowances` (any batch, proof-bearing or not).
    ///
    /// A proof's claim ends. Accepted: `submitted` (a failure to record it never turns the
    /// broadcast into a retryable failure). A determinate node refusal: the record read before the
    /// journal is restored. Anything else may have landed: the journal stays, for a later
    /// resolution.
    pub(super) fn record_write(&mut self, host: &dyn PlanHost, hash: &Felt, answer: &WriteAnswer) {
        let changes = self
            .invoke()
            .map_or(&[][..], |invoke| invoke.allowance_changes());
        if *answer != WriteAnswer::NodeError && !changes.is_empty() {
            host.record_allowances(hash, changes);
        }
        let Some(work) = self.work.proof.as_mut() else {
            return;
        };
        work.claim = None;
        let Some(m) = host.maturity() else {
            return;
        };
        let store = MaturityStore::new(m.storage);
        let scope = work.wait.scope();
        let _ = match (answer, &work.previous) {
            (WriteAnswer::Accepted, _) => store.write(
                scope,
                Some(&MaturityRecord::Submitted {
                    transaction_hash: *hash,
                    accepted_block: None,
                }),
            ),
            (WriteAnswer::NodeError, Some(previous)) => store.write(scope, previous.as_ref()),
            _ => Ok(()),
        };
    }
}
