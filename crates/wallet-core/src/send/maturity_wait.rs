//! The proving-block wait over the maturity store: the extension's `provingBlock`
//! (`official-sdk-maturity.ts`) as one sans-IO driver, shared by a proof-bearing `Plan` at
//! `Confirm` (`plan_proof`) and a proof's preparation before it is built (`privacy::prepare`).
//!
//! It reads the scope's record, resolves a `submitting` one (`maturity_resolve`), follows a
//! submitted prior write to its receipt and records its block (`replaceIfCurrentHash`), then polls
//! the tip until `proof_invoke::proving_block` answers, all inside `Maturity::budget_ms` on the
//! host's monotonic clock. A caller that checks more at the candidate block (the preparation's
//! historical-state readiness) answers `not_ready` to poll again.

use super::judge::Answer;
use super::maturity::{MaturityHost, MaturityRecord, MaturityRefusal, MaturityScope};
use super::maturity_resolve::{settle, ResolveRead, ResolveStep, Resolver};
use super::maturity_store::MaturityStore;
use super::proof_invoke::{Maturity, PriorWrite, ProvingWait, WaitRead, WaitStep};
use crate::host::ClockReading;

/// A chain read the wait asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaturityRead {
    /// Resolving a `submitting` record.
    Resolve(ResolveRead),
    /// Following a prior write, or reading the tip.
    Wait(WaitRead),
}

impl MaturityRead {
    /// Its JSON-RPC body under `id`.
    pub fn body(&self, id: u64) -> String {
        match self {
            Self::Resolve(read) => read.body(id),
            Self::Wait(read) => read.body(id),
        }
    }
}

/// The next thing the wait needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaturityStep {
    Read(MaturityRead),
    /// Sleep this many milliseconds, then `after_pause`.
    Pause(u32),
    /// The candidate proving block: past the prior write.
    Ready(u64),
    Refused(MaturityRefusal),
}

/// One scope's wait. Dropping it abandons the wait; the store keeps what was recorded.
#[derive(Debug)]
pub struct MaturityWait {
    scope: MaturityScope,
    maturity: Maturity,
    started: ClockReading,
    resolver: Option<Resolver>,
    wait: Option<ProvingWait>,
}

impl MaturityWait {
    /// Starts the wait for `scope`: reads its record and asks for the first read.
    /// `owned_by_live_send` is the extension's `liveSends.has(scope)` for a `submitting` record:
    /// `false` for a caller that holds the scope's claim (no other send can), `LiveSends::is_live`
    /// for one that does not.
    pub fn start(
        m: &MaturityHost<'_>,
        scope: MaturityScope,
        maturity: Maturity,
        owned_by_live_send: bool,
    ) -> (Self, MaturityStep) {
        let mut this = Self {
            scope,
            maturity,
            started: ClockReading::read(m.clock),
            resolver: None,
            wait: None,
        };
        let step = match MaturityStore::new(m.storage).read(&this.scope) {
            Err(error) => MaturityStep::Refused(error.refusal()),
            Ok(Some(MaturityRecord::Submitting(claim))) => {
                let mut resolver =
                    Resolver::new(&this.scope, claim, owned_by_live_send, maturity.depth);
                let step = resolver.start();
                this.resolver = Some(resolver);
                this.resolving(m, step)
            }
            Ok(None) => this.start_wait(m, None),
            Ok(Some(MaturityRecord::Released { accepted_block }))
            | Ok(Some(MaturityRecord::Submitted {
                accepted_block: Some(accepted_block),
                ..
            })) => this.start_wait(m, Some(PriorWrite::Accepted(accepted_block))),
            Ok(Some(MaturityRecord::Submitted {
                transaction_hash, ..
            })) => this.start_wait(m, Some(PriorWrite::Submitted(transaction_hash))),
        };
        (this, step)
    }

    pub fn scope(&self) -> &MaturityScope {
        &self.scope
    }

    /// The prior write's accepted block once the wait read its receipt (and recorded it).
    /// `None` before, or when the store already had it.
    pub fn prior_accepted_block(&self) -> Option<u64> {
        self.wait?.prior_accepted_block()
    }

    /// The answer to the last read (`None`: no usable reply).
    pub fn on_reply(&mut self, m: &MaturityHost<'_>, answer: Option<Answer>) -> MaturityStep {
        if let Err(refusal) = self.within_budget(m) {
            return MaturityStep::Refused(refusal);
        }
        if let Some(mut resolver) = self.resolver.take() {
            let step = resolver.on_reply(answer);
            self.resolver = Some(resolver);
            return self.resolving(m, step);
        }
        self.next_wait(m, |wait| wait.on_reply(answer))
    }

    /// The pause asked for has elapsed.
    pub fn after_pause(&mut self, m: &MaturityHost<'_>) -> MaturityStep {
        if let Err(refusal) = self.within_budget(m) {
            return MaturityStep::Refused(refusal);
        }
        self.next_wait(m, ProvingWait::after_pause)
    }

    /// The `Ready` block failed the caller's own check at it: poll again, or give up once the
    /// polls are spent.
    pub fn not_ready(&mut self, m: &MaturityHost<'_>) -> MaturityStep {
        if let Err(refusal) = self.within_budget(m) {
            return MaturityStep::Refused(refusal);
        }
        self.next_wait(m, ProvingWait::not_ready)
    }

    /// When the wait's budget lapses, on the host's monotonic clock in the boot it started in.
    pub fn deadline_ms(&self) -> u64 {
        self.started
            .monotonic_ms
            .saturating_add(self.maturity.budget_ms)
    }

    /// `Err` once the wait's budget has lapsed (or the clock cannot tell): for a caller's own
    /// reads inside the wait.
    pub fn within_budget(&self, m: &MaturityHost<'_>) -> Result<(), MaturityRefusal> {
        let budget = self.maturity.budget_ms;
        let elapsed = ClockReading::read(m.clock)
            .elapsed_since(&self.started.boot_id, self.started.monotonic_ms);
        match elapsed {
            Some(elapsed) if elapsed < budget => Ok(()),
            // A boot change or a clock that went back cannot be measured: the strict outcome.
            _ => Err(MaturityRefusal::wait_exceeded(budget)),
        }
    }

    fn resolving(&mut self, m: &MaturityHost<'_>, step: ResolveStep) -> MaturityStep {
        match step {
            ResolveStep::Read(read) => MaturityStep::Read(MaturityRead::Resolve(read)),
            ResolveStep::Done(resolution) => {
                self.resolver = None;
                if let Err(refusal) = self.within_budget(m) {
                    return MaturityStep::Refused(refusal);
                }
                match settle(&MaturityStore::new(m.storage), &self.scope, resolution) {
                    Ok(prior) => self.start_wait(m, prior),
                    Err(refusal) => MaturityStep::Refused(refusal),
                }
            }
        }
    }

    fn start_wait(&mut self, m: &MaturityHost<'_>, prior: Option<PriorWrite>) -> MaturityStep {
        let mut wait = ProvingWait::new(self.maturity, prior);
        let step = wait.start();
        self.proving(m, wait, step)
    }

    fn next_wait(
        &mut self,
        m: &MaturityHost<'_>,
        next: impl FnOnce(&mut ProvingWait) -> WaitStep,
    ) -> MaturityStep {
        let Some(mut wait) = self.wait else {
            return MaturityStep::Refused(MaturityRefusal::ServiceUnavailable);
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
            if store.replace_if_current_hash(&self.scope, &hash, Some(&accepted)) != Ok(true) {
                return MaturityStep::Refused(MaturityRefusal::Unresolved);
            }
        }
        self.proving(m, wait, step)
    }

    fn proving(&mut self, m: &MaturityHost<'_>, wait: ProvingWait, step: WaitStep) -> MaturityStep {
        self.wait = Some(wait);
        match step {
            WaitStep::Read(read) => MaturityStep::Read(MaturityRead::Wait(read)),
            WaitStep::Pause(delay_ms) => MaturityStep::Pause(delay_ms),
            WaitStep::Ready(block) => MaturityStep::Ready(block),
            WaitStep::Reverted | WaitStep::Failed => {
                MaturityStep::Refused(self.wait_failed(m, wait, step))
            }
        }
    }

    /// `priorWaitFailure` for a prior write followed to its receipt; a failure of the block
    /// polls themselves is the generic refusal.
    fn wait_failed(
        &self,
        m: &MaturityHost<'_>,
        wait: ProvingWait,
        step: WaitStep,
    ) -> MaturityRefusal {
        let Some(hash) = wait.submitted_hash() else {
            return MaturityRefusal::ServiceUnavailable;
        };
        let store = MaturityStore::new(m.storage);
        if step == WaitStep::Reverted {
            // A proven revert releases its record while the record still names it.
            let _ = store.replace_if_current_hash(&self.scope, &hash, None);
            return MaturityRefusal::ServiceUnavailable;
        }
        match store.read(&self.scope) {
            Ok(Some(record)) if record.names_hash(&hash) => MaturityRefusal::Unresolved,
            _ => MaturityRefusal::ServiceUnavailable,
        }
    }
}
