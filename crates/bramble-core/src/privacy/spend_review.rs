//! Drive the public reads, opaque balance read, and independent quote for a private spend.

use wallet_core::privacy::plan::PrivacyReadPlan;
use wallet_core::privacy::types::{PrivacyFailure, PrivacyStep};
use wallet_core::send::proof_relay::QuoteRefusal;

use super::{
    config, proof_relay, public_reads, public_rpc, rpc, token, Candidate, Checks, ClockReading,
    Error, FeeBound, Felt, Frozen, PriceReads, PrivacyError, PrivacyReply, Stage, State, Step,
    Strk20ProofError, Strk20ProofPurpose, Strk20SpendSession, TimedReply, WalletCore,
    RPC_TIMEOUT_MS,
};
use crate::networks;

impl Strk20SpendSession {
    fn finish_review(
        &self,
        state: &mut State,
        clock: &ClockReading,
        candidate: Candidate,
        fee: proof_relay::FeeWithdrawal,
    ) -> Result<Step, Error> {
        let balances = state
            .review_balances
            .take()
            .ok_or(Strk20ProofError::Refused)?;
        self.spend
            .affordable(self.spender.network(), &balances, Some(fee))?;
        let frozen = Frozen {
            fee,
            pool_fee: candidate.pool_fee,
            recipient_key: candidate.recipient_key,
            quoted_at: clock.clone(),
        };
        let review = frozen.review(
            self.spender.account_id(),
            &self.spend,
            &token(self.spender.network(), fee.token)?,
        );
        state.frozen = Some(frozen);
        state.stage = Stage::Review;
        Ok(Step::Review { review })
    }

    pub(super) fn review_step(
        &self,
        state: &mut State,
        core: &WalletCore,
        clock: &ClockReading,
        stage: Stage,
        mut reply: TimedReply,
    ) -> Result<Step, Error> {
        let now = clock.monotonic_ms;
        match stage {
            Stage::Start if matches!(reply.0, Some(PrivacyReply::Start { .. })) => {
                let request = state.request(now, RPC_TIMEOUT_MS);
                let step = public_rpc(
                    request.id,
                    rpc::chain_id_request(request.id),
                    Strk20ProofPurpose::ChainId,
                    request.deadline,
                );
                state.stage = Stage::Chain(request);
                Ok(Step::Proof { step })
            }
            Stage::Chain(request) => {
                match rpc::verify_chain_id(
                    reply.rpc(&request, now)?,
                    request.id,
                    self.spender.network(),
                ) {
                    Ok(true) => {}
                    Ok(false) => return Err(Strk20ProofError::WrongChain.into()),
                    Err(_) => return Err(Strk20ProofError::ServiceUnavailable.into()),
                }
                self.next_public(
                    state,
                    now,
                    Checks {
                        reads: public_reads(&self.spend, None),
                        recipient_key: None,
                    },
                )
            }
            Stage::Public {
                mut checks,
                read,
                request,
            } => {
                read.accept(
                    request.id,
                    reply.rpc(&request, now)?,
                    self.spend.sender_key,
                    &mut checks.recipient_key,
                )?;
                self.next_public(state, now, checks)
            }
            Stage::Balances {
                plan,
                recipient_key,
                deadline,
            } if now < deadline => {
                self.balance_step(state, core, clock, plan, recipient_key, reply)
            }
            Stage::Balances { .. } => Err(Strk20ProofError::ServiceUnavailable.into()),
            Stage::Price {
                candidate,
                mut reads,
                leg,
                request,
            } => {
                if let Some((status, body)) = reply.http(&request, now) {
                    reads.accept(leg, status, body.to_vec());
                    self.next_price(state, candidate, reads, now)
                } else {
                    self.fallback_quote(state, candidate, now)
                }
            }
            Stage::Quote {
                candidate,
                token: quoted_token,
                bound,
                request,
            } => {
                let (status, body) = reply.http(&request, now).ok_or(Error::InvalidQuote)?;
                match proof_relay::judge_quote(
                    request.id,
                    status,
                    &body,
                    self.spender.address(),
                    quoted_token,
                    bound,
                ) {
                    Ok(fee) => self.finish_review(state, clock, candidate, fee),
                    Err(QuoteRefusal::UnsupportedToken) if quoted_token != self.fallback => {
                        self.fallback_quote(state, candidate, now)
                    }
                    _ => Err(Error::InvalidQuote),
                }
            }
            _ => Err(PrivacyError::OutOfOrder.into()),
        }
    }

    pub(super) fn next_public(
        &self,
        state: &mut State,
        now: u64,
        mut checks: Checks,
    ) -> Result<Step, Error> {
        if let Some(read) = checks.reads.pop_front() {
            let request = state.request(now, RPC_TIMEOUT_MS);
            let (body, purpose) =
                read.request(request.id, &self.spend, self.spender.address(), &self.route)?;
            let step = public_rpc(request.id, body, purpose, request.deadline);
            state.stage = Stage::Public {
                checks,
                read,
                request,
            };
            return Ok(Step::Proof { step });
        }
        self.start_balances(state, now, checks.recipient_key)
    }

    fn start_balances(
        &self,
        state: &mut State,
        now: u64,
        recipient_key: Option<Felt>,
    ) -> Result<Step, Error> {
        let mut network = networks::info(self.spender.network()).clone();
        network.tokens = vec![self.spend.token.clone()];
        if self.spend.token_address != self.fallback {
            network
                .tokens
                .push(token(self.spender.network(), self.fallback)?);
        }
        let limits = &config::routing().limits;
        let mut plan = Box::new(
            PrivacyReadPlan::new(
                &network,
                self.spender.account_id().to_owned(),
                self.spender.address(),
                self.route.clone(),
                limits.clone(),
            )
            .map_err(PrivacyError::from)?
            .with_request_namespace(state.read_namespace),
        );
        state.read_namespace += 1;
        let step = plan
            .advance(&self.read_host(), PrivacyReply::Start { now_ms: now })
            .map_err(PrivacyError::from)?;
        self.continue_balances(state, plan, recipient_key, now, step)
    }

    fn balance_step(
        &self,
        state: &mut State,
        core: &WalletCore,
        clock: &ClockReading,
        mut plan: Box<PrivacyReadPlan>,
        recipient_key: Option<Felt>,
        reply: TimedReply,
    ) -> Result<Step, Error> {
        let now = clock.monotonic_ms;
        match plan
            .advance(&self.read_host(), reply.take())
            .map_err(PrivacyError::from)?
        {
            PrivacyStep::Finished { state: balances } => {
                let pool_fee = self.spend.affordable(
                    self.spender.network(),
                    &balances,
                    state.frozen.as_ref().map(|terms| terms.fee),
                )?;
                if let Some(terms) = &state.frozen {
                    if pool_fee != terms.pool_fee || !terms.live(clock) {
                        return Err(Error::ReviewChanged);
                    }
                    self.spend.check_recipient(core, &self.spender)?;
                    let host = self.host(state.frozen.as_ref())?;
                    let step = state
                        .preparation
                        .as_mut()
                        .ok_or(Strk20ProofError::Refused)?
                        .gate_passed(&host)
                        .map_err(PrivacyError::from)?;
                    return self.proof_step(state, clock, step);
                }
                if pool_fee == 0 {
                    return Err(Error::InvalidQuote);
                }
                state.review_balances = Some(balances);
                let candidate = Candidate {
                    pool_fee,
                    recipient_key,
                };
                if self.spend.token_address == self.fallback {
                    return self.fallback_quote(state, candidate, now);
                }
                let strk = token(self.spender.network(), self.spend.strk)?;
                match PriceReads::new(&strk, &self.spend.token, now) {
                    Some(reads) => self.next_price(state, candidate, Box::new(reads), now),
                    None => self.fallback_quote(state, candidate, now),
                }
            }
            PrivacyStep::Failed { failure } => Err(match failure {
                PrivacyFailure::Locked => PrivacyError::Locked.into(),
                PrivacyFailure::WrongChain => Strk20ProofError::WrongChain.into(),
                PrivacyFailure::RateLimited => Strk20ProofError::RateLimited.into(),
                PrivacyFailure::OtherWallet => Strk20ProofError::OtherWallet.into(),
                PrivacyFailure::RegistrationUnchecked => {
                    Strk20ProofError::RegistrationUnchecked.into()
                }
                _ => Strk20ProofError::ServiceUnavailable.into(),
            }),
            step => self.continue_balances(state, plan, recipient_key, now, step),
        }
    }

    fn continue_balances(
        &self,
        state: &mut State,
        plan: Box<PrivacyReadPlan>,
        recipient_key: Option<Felt>,
        now: u64,
        step: PrivacyStep,
    ) -> Result<Step, Error> {
        let timeout = match &step {
            PrivacyStep::Rpc { .. } => RPC_TIMEOUT_MS,
            PrivacyStep::Post { .. } => config::routing().limits.discovery_budget_ms,
            PrivacyStep::Wait { delay_ms } => RPC_TIMEOUT_MS + u64::from(*delay_ms),
            _ => return Err(Strk20ProofError::ServiceUnavailable.into()),
        };
        let deadline = now.saturating_add(timeout);
        state.stage = Stage::Balances {
            plan,
            recipient_key,
            deadline,
        };
        Ok(Step::BalanceRead {
            step: step.into(),
            deadline_ms: deadline,
        })
    }

    fn next_price(
        &self,
        state: &mut State,
        candidate: Candidate,
        mut reads: Box<PriceReads>,
        now: u64,
    ) -> Result<Step, Error> {
        if let Some(leg) = reads.requests.pop_front() {
            let request = state.request(now, leg.request.deadline_ms);
            let step = Step::Price {
                id: request.id,
                url: leg.request.url.clone(),
                deadline_ms: request.deadline,
                max_response_bytes: leg.request.max_body_bytes,
            };
            state.stage = Stage::Price {
                candidate,
                reads,
                leg,
                request,
            };
            return Ok(step);
        }
        let strk = token(self.spender.network(), self.spend.strk)?;
        match reads.ceiling(&strk, &self.spend.token, candidate.pool_fee) {
            Some(ceiling) => Ok(self.quote(
                state,
                candidate,
                self.spend.token_address,
                FeeBound::AtMost(ceiling),
                now,
            )),
            None => self.fallback_quote(state, candidate, now),
        }
    }

    fn fallback_quote(
        &self,
        state: &mut State,
        candidate: Candidate,
        now: u64,
    ) -> Result<Step, Error> {
        Ok(self.quote(
            state,
            candidate,
            self.fallback,
            FeeBound::Exact(candidate.pool_fee),
            now,
        ))
    }

    fn quote(
        &self,
        state: &mut State,
        candidate: Candidate,
        token: Felt,
        bound: FeeBound,
        now: u64,
    ) -> Step {
        let request = state.request(now, proof_relay::TIMEOUT_MS);
        let body = proof_relay::quote_body(request.id, &self.route.pool, &token);
        let step = Step::RelayQuote {
            id: request.id,
            url: self.paymaster.url.clone(),
            body: body.to_vec(),
            deadline_ms: request.deadline,
            max_response_bytes: proof_relay::MAX_REPLY_BYTES as u64,
        };
        state.stage = Stage::Quote {
            candidate,
            token,
            bound,
            request,
        };
        step
    }
}
