//! A proof-bearing batch inside a plan: the extension's `submitAccepted` around `submitPrepared`.
//!
//! At `Confirm` the plan claims its scope (`LiveSends::claim`, the extension's per-scope queue
//! and `liveSends`), reads the scope's record, resolves a `submitting` one (`maturity_resolve`),
//! follows a submitted prior write to its receipt and records its block
//! (`replaceIfCurrentHash`), then waits for the proving block (`ProvingWait`), all inside
//! `Maturity::budget_ms` on the host's monotonic clock. The submit's reads follow as for any
//! batch. Just before the signed write leaves, the plan journals it (`submitting` with its hash,
//! sender and nonce); an accepted write is recorded `submitted`; a determinate node refusal
//! restores the record read before the journal; an indeterminate answer keeps the journal. The
//! claim ends with the write's answer, or when the plan closes or is dropped.
//!
//! Two deliberate differences from the extension, each because the core sees exactly when the
//! write leaves: no unsigned `account` claim is written before the submit's reads (a failure
//! before the journal leaves the record as it was, where the extension writes the claim and a
//! later resolution clears it, dropping the record it replaced); and the receipt of the write
//! itself is not awaited inside the claim (the next proof's wait follows the `submitted` record
//! to its receipt, as the extension's does for a write whose receipt wait failed).

use super::judge::{Answer, WriteAnswer};
use super::maturity::{Claim, LiveClaim, MaturityRecord, MaturityRefusal, MaturityScope};
use super::maturity::{MaturityHost, SignedSubmission};
use super::maturity_resolve::{settle, ResolveRead, ResolveStep, Resolver};
use super::maturity_store::MaturityStore;
use super::plan::{AfterWait, Expect, Kind, Plan, PlanHost};
use super::proof_invoke::{Maturity, PriorWrite, Proof, ProvingWait, WaitRead, WaitStep};
use super::types::{RpcPurpose, SendFailure, SendFailureCode as Code, SendStep};
use crate::host::ClockReading;
use crate::Felt;

/// The plan's hold on its scope, from `Confirm` to the write's answer.
pub(crate) struct ProofWork {
    scope: MaturityScope,
    maturity: Maturity,
    started: ClockReading,
    claim: Option<LiveClaim>,
    resolver: Option<Resolver>,
    wait: Option<ProvingWait>,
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

    /// The prior write's accepted block once the wait read its receipt (the plan has recorded it
    /// in the maturity store). `None` before, or when the store already had it.
    pub fn prior_accepted_block(&self) -> Option<u64> {
        self.work.proof.as_ref()?.wait?.prior_accepted_block()
    }

    /// Ends the plan's claim on its scope: the write has its answer, or the plan stopped.
    pub(super) fn release_scope(&mut self) {
        if let Some(work) = self.work.proof.as_mut() {
            work.claim = None;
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
        let Some(claim) = m.live.claim(&scope) else {
            return Some(self.refuse_proof(MaturityRefusal::Unresolved));
        };
        let record = MaturityStore::new(m.storage).read(&scope);
        self.work.proof = Some(Box::new(ProofWork {
            scope: scope.clone(),
            maturity,
            started: ClockReading::read(m.clock),
            claim: Some(claim),
            resolver: None,
            wait: None,
            previous: None,
        }));
        Some(match record {
            Err(error) => self.refuse_proof(error.refusal()),
            Ok(Some(MaturityRecord::Submitting(claim))) => {
                let mut resolver = Resolver::new(&scope, claim, false, maturity.depth);
                let step = resolver.start();
                self.resolving(host, resolver, step)
            }
            Ok(None) => self.start_wait(host, None),
            Ok(Some(MaturityRecord::Released { accepted_block }))
            | Ok(Some(MaturityRecord::Submitted {
                accepted_block: Some(accepted_block),
                ..
            })) => self.start_wait(host, Some(PriorWrite::Accepted(accepted_block))),
            Ok(Some(MaturityRecord::Submitted {
                transaction_hash, ..
            })) => self.start_wait(host, Some(PriorWrite::Submitted(transaction_hash))),
        })
    }

    /// The maturity host and the scope, once the budget allows another step.
    fn proof_context<'h>(
        &self,
        host: &'h dyn PlanHost,
    ) -> Result<(MaturityHost<'h>, MaturityScope), MaturityRefusal> {
        let (Some(work), Some(m)) = (self.work.proof.as_ref(), host.maturity()) else {
            return Err(MaturityRefusal::ServiceUnavailable);
        };
        let budget = work.maturity.budget_ms;
        let elapsed = ClockReading::read(m.clock)
            .elapsed_since(&work.started.boot_id, work.started.monotonic_ms);
        match elapsed {
            Some(elapsed) if elapsed < budget => Ok((m, work.scope.clone())),
            // A boot change or a clock that went back cannot be measured: the strict outcome.
            _ => Err(MaturityRefusal::wait_exceeded(budget)),
        }
    }

    fn resolving(
        &mut self,
        host: &dyn PlanHost,
        resolver: Resolver,
        step: ResolveStep,
    ) -> SendStep {
        if let Some(work) = self.work.proof.as_mut() {
            work.resolver = Some(resolver);
        }
        match step {
            ResolveStep::Read(read) => {
                let purpose = match read {
                    ResolveRead::Status(_) => RpcPurpose::TransactionStatus,
                    ResolveRead::NonceAt { .. } => RpcPurpose::Nonce,
                    ResolveRead::BlockNumber
                    | ResolveRead::BlockAt(_)
                    | ResolveRead::StorageAt { .. } => RpcPurpose::AcceptedBlock,
                };
                self.rpc(Expect::Resolving, purpose, false, |_, id| read.body(id))
            }
            ResolveStep::Done(resolution) => {
                let (m, scope) = match self.proof_context(host) {
                    Ok(context) => context,
                    Err(refusal) => return self.refuse_proof(refusal),
                };
                match settle(&MaturityStore::new(m.storage), &scope, resolution) {
                    Ok(prior) => self.start_wait(host, prior),
                    Err(refusal) => self.refuse_proof(refusal),
                }
            }
        }
    }

    pub(super) fn on_resolving(&mut self, host: &dyn PlanHost, answer: Option<Answer>) -> SendStep {
        if let Err(refusal) = self.proof_context(host) {
            return self.refuse_proof(refusal);
        }
        let resolver = self
            .work
            .proof
            .as_mut()
            .and_then(|work| work.resolver.take());
        let Some(mut resolver) = resolver else {
            return self.refuse_proof(MaturityRefusal::ServiceUnavailable);
        };
        let step = resolver.on_reply(answer);
        self.resolving(host, resolver, step)
    }

    fn start_wait(&mut self, host: &dyn PlanHost, prior: Option<PriorWrite>) -> SendStep {
        let Some(maturity) = self.work.proof.as_ref().map(|work| work.maturity) else {
            return self.refuse_proof(MaturityRefusal::ServiceUnavailable);
        };
        let mut wait = ProvingWait::new(maturity, prior);
        let step = wait.start();
        self.proving(host, wait, step)
    }

    pub(super) fn on_proving(&mut self, host: &dyn PlanHost, answer: Option<Answer>) -> SendStep {
        self.next_wait(host, |wait| wait.on_reply(answer))
    }

    pub(super) fn after_proving_pause(&mut self, host: &dyn PlanHost) -> SendStep {
        self.next_wait(host, ProvingWait::after_pause)
    }

    fn next_wait(
        &mut self,
        host: &dyn PlanHost,
        next: impl FnOnce(&mut ProvingWait) -> WaitStep,
    ) -> SendStep {
        let (m, scope) = match self.proof_context(host) {
            Ok(context) => context,
            Err(refusal) => return self.refuse_proof(refusal),
        };
        let Some(mut wait) = self.work.proof.as_ref().and_then(|work| work.wait) else {
            return self.refuse_proof(MaturityRefusal::ServiceUnavailable);
        };
        let following = wait.submitted_hash();
        let step = next(&mut wait);
        // The receipt wait is a gap: record its block only while the record still names that
        // write, and fail closed if a newer write replaced it meanwhile (mc-wallet #474 item 1).
        if let (Some(hash), Some(block)) = (following, wait.prior_accepted_block()) {
            let accepted = MaturityRecord::Submitted {
                transaction_hash: hash,
                accepted_block: Some(block),
            };
            let store = MaturityStore::new(m.storage);
            if store.replace_if_current_hash(&scope, &hash, Some(&accepted)) != Ok(true) {
                return self.refuse_proof(MaturityRefusal::Unresolved);
            }
        }
        self.proving(host, wait, step)
    }

    fn proving(&mut self, host: &dyn PlanHost, wait: ProvingWait, step: WaitStep) -> SendStep {
        if let Some(work) = self.work.proof.as_mut() {
            work.wait = Some(wait);
        }
        match step {
            WaitStep::Read(read) => {
                let purpose = match read {
                    WaitRead::Status(_) => RpcPurpose::TransactionStatus,
                    WaitRead::Receipt(_) => RpcPurpose::TransactionReceipt,
                    WaitRead::BlockNumber => RpcPurpose::AcceptedBlock,
                };
                self.rpc(Expect::Proving, purpose, false, |_, id| read.body(id))
            }
            WaitStep::Pause(delay_ms) => self.wait(delay_ms, AfterWait::Proving),
            WaitStep::Ready(_) => self.ready(host),
            WaitStep::Reverted | WaitStep::Failed => self.wait_failed(host, wait, step),
        }
    }

    /// `priorWaitFailure` for a prior write followed to its receipt; a failure of the block
    /// polls themselves is the generic refusal.
    fn wait_failed(&mut self, host: &dyn PlanHost, wait: ProvingWait, step: WaitStep) -> SendStep {
        let scope = self.work.proof.as_ref().map(|work| work.scope.clone());
        let (Some(hash), Some(m), Some(scope)) = (wait.submitted_hash(), host.maturity(), scope)
        else {
            return self.refuse_proof(MaturityRefusal::ServiceUnavailable);
        };
        let store = MaturityStore::new(m.storage);
        if step == WaitStep::Reverted {
            // A proven revert releases its record while the record still names it.
            let _ = store.replace_if_current_hash(&scope, &hash, None);
            return self.refuse_proof(MaturityRefusal::ServiceUnavailable);
        }
        match store.read(&scope) {
            Ok(Some(record)) if record.names_hash(&hash) => {
                self.refuse_proof(MaturityRefusal::Unresolved)
            }
            _ => self.refuse_proof(MaturityRefusal::ServiceUnavailable),
        }
    }

    /// The proving block is known: read the record a refused write would restore, then the
    /// submit's reads.
    fn ready(&mut self, host: &dyn PlanHost) -> SendStep {
        let (m, scope) = match self.proof_context(host) {
            Ok(context) => context,
            Err(refusal) => return self.refuse_proof(refusal),
        };
        match MaturityStore::new(m.storage).read(&scope) {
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
        match MaturityStore::new(m.storage).write(&work.scope, Some(&signed)) {
            Ok(()) => Ok(()),
            Err(error) => Err(self.refuse_proof(error.refusal())),
        }
    }

    /// Records the write's answer and ends the claim. Accepted: `submitted` (a failure to record
    /// it never turns the broadcast into a retryable failure). A determinate node refusal: the
    /// record read before the journal is restored. Anything else may have landed: the journal
    /// stays, for a later resolution.
    pub(super) fn record_write(&mut self, host: &dyn PlanHost, hash: &Felt, answer: &WriteAnswer) {
        let Some(work) = self.work.proof.as_mut() else {
            return;
        };
        work.claim = None;
        let Some(m) = host.maturity() else {
            return;
        };
        let store = MaturityStore::new(m.storage);
        let _ = match (answer, &work.previous) {
            (WriteAnswer::Accepted, _) => store.write(
                &work.scope,
                Some(&MaturityRecord::Submitted {
                    transaction_hash: *hash,
                    accepted_block: None,
                }),
            ),
            (WriteAnswer::NodeError, Some(previous)) => store.write(&work.scope, previous.as_ref()),
            _ => Ok(()),
        };
    }
}
