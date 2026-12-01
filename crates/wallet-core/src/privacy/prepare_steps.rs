//! Reply handling for `ProofPreparation`, one function per transition. Each leaves the stage at
//! what the step it returns needs; a terminal step leaves it for `advance` to close.

use zeroize::Zeroize;

use super::entropy::Entropy;
use super::job::{ProofJob, ProofPurpose, ProofStep};
use super::judge::rpc_throttled;
use super::prepare::{
    Phase, PrepareHost, PrepareRefusal, PrepareStep, Prepared, ProofPreparation, Stage,
};
use super::proof::ProofRefusal;
use super::readiness::Readiness;
use super::types::{PrivacyError, PrivacyFailure, PrivacyReply};
use crate::host::ClockReading;
use crate::send::judge;
use crate::send::maturity::{MaturityHost, MaturityRefusal};
use crate::send::maturity_wait::{MaturityRead, MaturityStep, MaturityWait};
use crate::send::proof_invoke::WaitRead;

fn fail(refusal: PrepareRefusal) -> PrepareStep {
    PrepareStep::Failed { refusal }
}

impl<E: Entropy> ProofPreparation<E> {
    /// Feeds the last reply (`Start` first) and returns the next step. A reply that is not the
    /// one outstanding returns `OutOfOrder` and closes the preparation; so does any terminal
    /// step.
    pub fn advance(
        &mut self,
        host: &dyn PrepareHost,
        reply: PrivacyReply,
    ) -> Result<PrepareStep, PrivacyError> {
        if matches!(self.stage, Stage::Closed) {
            return Err(PrivacyError::PlanClosed);
        }
        let result = self.step(host, reply);
        self.close_unless_running(&result);
        result
    }

    /// The flow's gate passed: build and prove. Anything but a preparation at `Gate` is
    /// `OutOfOrder`, and closes it.
    pub fn gate_passed(&mut self, host: &dyn PrepareHost) -> Result<PrepareStep, PrivacyError> {
        let result = match (&self.stage, host.maturity()) {
            (Stage::Closed, _) => return Err(PrivacyError::PlanClosed),
            (Stage::Gate, Some(m)) => Ok(self.start_job(host, &m)),
            (Stage::Gate, None) => Ok(fail(PrepareRefusal::Maturity(
                MaturityRefusal::ServiceUnavailable,
            ))),
            _ => Err(PrivacyError::OutOfOrder),
        };
        self.close_unless_running(&result);
        result
    }

    fn close_unless_running(&mut self, result: &Result<PrepareStep, PrivacyError>) {
        if !matches!(result, Ok(PrepareStep::Request(_) | PrepareStep::Gate)) {
            self.close();
        }
    }

    fn step(
        &mut self,
        host: &dyn PrepareHost,
        mut reply: PrivacyReply,
    ) -> Result<PrepareStep, PrivacyError> {
        let Some(m) = host.maturity() else {
            wipe(&mut reply);
            return Ok(fail(PrepareRefusal::Maturity(
                MaturityRefusal::ServiceUnavailable,
            )));
        };
        let stage = std::mem::replace(&mut self.stage, Stage::Closed);
        Ok(match (stage, reply) {
            (Stage::Fresh, PrivacyReply::Start { .. })
            | (Stage::Pausing, PrivacyReply::WaitElapsed { .. }) => self.start_round(host, &m),
            (
                Stage::Maturity {
                    mut wait,
                    read: Some((id, read)),
                },
                PrivacyReply::Rpc { id: got, body, .. },
            ) if id == got => {
                let answer = judge::answer(&body, id);
                // `matureCandidate`'s tip read throws the node's `RpcError` straight out of the
                // wait, so a throttled one retries the round; every other read is judged.
                if read == MaturityRead::Wait(WaitRead::BlockNumber)
                    && rpc_throttled(answer.as_ref())
                {
                    if let Err(refusal) = wait.within_budget(&m) {
                        return Ok(fail(PrepareRefusal::Maturity(refusal)));
                    }
                    return Ok(self.retry_or(ProofRefusal::Throttled));
                }
                let step = wait.on_reply(&m, answer);
                self.maturity(host, &m, wait, step)
            }
            (
                Stage::Maturity {
                    mut wait,
                    read: Some((id, _)),
                },
                PrivacyReply::TransportFailure { id: got, .. },
            ) if id == got => {
                let step = wait.on_reply(&m, None);
                self.maturity(host, &m, wait, step)
            }
            (
                Stage::Maturity {
                    mut wait,
                    read: None,
                },
                PrivacyReply::WaitElapsed { .. },
            ) => {
                let step = wait.after_pause(&m);
                self.maturity(host, &m, wait, step)
            }
            (
                Stage::Ready {
                    wait,
                    readiness,
                    block,
                    id,
                },
                reply,
            ) => {
                let answer = match reply {
                    PrivacyReply::Rpc { id: got, body, .. } if got == id => {
                        judge::answer(&body, id)
                    }
                    PrivacyReply::TransportFailure { id: got, .. } if got == id => None,
                    mut other => {
                        wipe(&mut other);
                        return Err(PrivacyError::OutOfOrder);
                    }
                };
                self.on_readiness(host, &m, wait, readiness, block, answer)
            }
            (Stage::Job { phase, started }, reply) => {
                return self.on_job(host, &m, phase, started, reply);
            }
            (_, mut reply) => {
                wipe(&mut reply);
                return Err(PrivacyError::OutOfOrder);
            }
        })
    }

    /// A round from its start: the maturity wait, or for a resumed request the gate.
    fn start_round(&mut self, host: &dyn PrepareHost, m: &MaturityHost<'_>) -> PrepareStep {
        if self
            .claim
            .as_ref()
            .is_some_and(|claim| !claim.is_held_by(m.live))
        {
            return fail(PrepareRefusal::InvalidScope);
        }
        // Held by this preparation, the scope has no other send; unclaimed, another may hold it.
        let owned = self.claim.is_none() && m.live.is_live(&self.scope);
        let (wait, step) = MaturityWait::start(m, self.scope.clone(), self.inputs.maturity, owned);
        self.maturity(host, m, wait, step)
    }

    fn maturity(
        &mut self,
        host: &dyn PrepareHost,
        m: &MaturityHost<'_>,
        mut wait: MaturityWait,
        step: MaturityStep,
    ) -> PrepareStep {
        match step {
            MaturityStep::Read(read) => {
                let id = self.next_id();
                let body = read.body(id);
                self.stage = Stage::Maturity {
                    wait,
                    read: Some((id, read)),
                };
                PrepareStep::Request(ProofStep::Rpc {
                    id,
                    body,
                    purpose: ProofPurpose::Maturity,
                })
            }
            MaturityStep::Pause(delay_ms) => {
                self.stage = Stage::Maturity { wait, read: None };
                PrepareStep::Request(ProofStep::Wait {
                    delay_ms: u64::from(delay_ms),
                })
            }
            MaturityStep::Ready(block) => {
                if let Some((held, _)) = &self.resume {
                    if wait
                        .prior_accepted_block()
                        .is_some_and(|prior| prior >= held.proving_block)
                    {
                        return PrepareStep::Expired;
                    }
                    return self.ready(host, m, held.proving_block);
                }
                let Some(state) = self.historical else {
                    return self.ready(host, m, block);
                };
                let job = &self.inputs.job;
                match Readiness::new(state, job.account, &job.actions, block) {
                    Some(readiness) => self.read_readiness(host, m, wait, readiness, block),
                    None => {
                        let step = wait.not_ready(m);
                        self.maturity(host, m, wait, step)
                    }
                }
            }
            MaturityStep::Refused(refusal) => fail(PrepareRefusal::Maturity(refusal)),
        }
    }

    fn read_readiness(
        &mut self,
        host: &dyn PrepareHost,
        m: &MaturityHost<'_>,
        wait: MaturityWait,
        readiness: Readiness,
        block: u64,
    ) -> PrepareStep {
        let id = self.next_id();
        let Some(body) = readiness.next_body(id) else {
            return self.ready(host, m, block);
        };
        self.stage = Stage::Ready {
            wait,
            readiness,
            block,
            id,
        };
        PrepareStep::Request(ProofStep::Rpc {
            id,
            body,
            purpose: ProofPurpose::Readiness,
        })
    }

    fn on_readiness(
        &mut self,
        host: &dyn PrepareHost,
        m: &MaturityHost<'_>,
        mut wait: MaturityWait,
        mut readiness: Readiness,
        block: u64,
        answer: Option<judge::Answer>,
    ) -> PrepareStep {
        if let Err(refusal) = wait.within_budget(m) {
            return fail(PrepareRefusal::Maturity(refusal));
        }
        if readiness.passed(answer) {
            return self.read_readiness(host, m, wait, readiness, block);
        }
        let step = wait.not_ready(m);
        self.maturity(host, m, wait, step)
    }

    /// The proving block is picked: the job proves at it, once the gate passes (a simulation's
    /// at once).
    fn ready(&mut self, host: &dyn PrepareHost, m: &MaturityHost<'_>, block: u64) -> PrepareStep {
        self.inputs.job.proving_block = block;
        if let Some(job) = self.job.as_mut() {
            job.inputs.proving_block = block;
        }
        self.gate_or_job(host, m)
    }

    fn gate_or_job(&mut self, host: &dyn PrepareHost, m: &MaturityHost<'_>) -> PrepareStep {
        if self.inputs.simulate {
            return self.start_job(host, m);
        }
        self.stage = Stage::Gate;
        PrepareStep::Gate
    }

    fn start_job(&mut self, host: &dyn PrepareHost, m: &MaturityHost<'_>) -> PrepareStep {
        let started = ClockReading::read(m.clock);
        let now_ms = started.monotonic_ms;
        let phase = match self.resume {
            Some(_) => Phase::Proving,
            None => Phase::BuildingProofRequest,
        };
        let Some(job) = self.job.as_mut() else {
            return fail(PrepareRefusal::Maturity(
                MaturityRefusal::ServiceUnavailable,
            ));
        };
        job.bind_relay_invoke = self.bind_relay_invoke;
        let step = job.advance(host, PrivacyReply::Start { now_ms });
        self.stage = Stage::Job { phase, started };
        match step {
            Ok(step) => self.job_step(m, step),
            Err(_) => fail(PrepareRefusal::Maturity(
                MaturityRefusal::ServiceUnavailable,
            )),
        }
    }

    fn on_job(
        &mut self,
        host: &dyn PrepareHost,
        m: &MaturityHost<'_>,
        phase: Phase,
        started: ClockReading,
        mut reply: PrivacyReply,
    ) -> Result<PrepareStep, PrivacyError> {
        let budget_ms = self.budget_ms(phase);
        let elapsed =
            ClockReading::read(m.clock).elapsed_since(&started.boot_id, started.monotonic_ms);
        if !elapsed.is_some_and(|elapsed| elapsed < budget_ms) {
            wipe(&mut reply);
            return Ok(fail(PrepareRefusal::WaitExceeded { phase, budget_ms }));
        }
        let Some(job) = self.job.as_mut() else {
            wipe(&mut reply);
            return Err(PrivacyError::OutOfOrder);
        };
        let step = job.advance(host, reply)?;
        self.stage = Stage::Job { phase, started };
        Ok(self.job_step(m, step))
    }

    fn job_step(&mut self, m: &MaturityHost<'_>, step: ProofStep) -> PrepareStep {
        match step {
            ProofStep::Post {
                purpose: ProofPurpose::Prove,
                ..
            } => {
                // The first prove request ends the request's budget and starts the prover's.
                if let Stage::Job {
                    phase: phase @ Phase::BuildingProofRequest,
                    started,
                } = &mut self.stage
                {
                    *phase = Phase::Proving;
                    *started = ClockReading::read(m.clock);
                }
                PrepareStep::Request(step)
            }
            ProofStep::Post { .. } | ProofStep::Rpc { .. } | ProofStep::Wait { .. } => {
                PrepareStep::Request(step)
            }
            ProofStep::Finished { proof } if self.inputs.simulate => {
                PrepareStep::Simulated { call: proof.call }
            }
            ProofStep::Finished { proof } => {
                let proving_block = match &self.resume {
                    Some((held, _)) => held.proving_block,
                    None => self.inputs.job.proving_block,
                };
                PrepareStep::Proved(Prepared {
                    proof,
                    proving_block,
                    claim: self.claim.take(),
                })
            }
            ProofStep::Held { held } => PrepareStep::Held(super::prepare::HeldPreparation {
                held,
                claim: self.claim.take(),
            }),
            ProofStep::Expired => PrepareStep::Expired,
            ProofStep::Failed { refusal } => self.retry_or(refusal),
        }
    }

    /// Another round after `attempt × 1 s` when `refusal` is a throttle and rounds remain, with a
    /// new job (its entropy carried over); otherwise the end.
    fn retry_or(&mut self, refusal: ProofRefusal) -> PrepareStep {
        let throttled = matches!(
            refusal,
            ProofRefusal::Throttled | ProofRefusal::Discovery(PrivacyFailure::RateLimited)
        );
        if !throttled || self.round >= self.inputs.rounds {
            return fail(PrepareRefusal::Proof(refusal));
        }
        let Some(ProofJob { entropy, .. }) = self.job.take() else {
            return fail(PrepareRefusal::Proof(refusal));
        };
        let job = match ProofJob::with_entropy(&self.network, self.inputs.job.clone(), entropy) {
            Ok(job) => job,
            Err(refusal) => return fail(PrepareRefusal::Proof(refusal)),
        };
        self.job = Some(match &self.resume {
            Some((held, marker)) => job.resumed(held.clone(), *marker),
            None => job,
        });
        let delay_ms = u64::from(self.round).saturating_mul(1_000);
        self.round += 1;
        self.stage = Stage::Pausing;
        PrepareStep::Request(ProofStep::Wait { delay_ms })
    }
}

/// An HTTP reply the preparation does not hand on may still carry discovery data: wipe it.
fn wipe(reply: &mut PrivacyReply) {
    if let PrivacyReply::Http { body, .. } = reply {
        body.zeroize();
    }
}
