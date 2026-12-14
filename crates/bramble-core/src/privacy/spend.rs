//! Single-use mobile review and execution for a private send or unshield.

use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};

use wallet_core::portfolio::prices::PriceRequest;
use wallet_core::privacy::config::Route;
use wallet_core::privacy::plan::PrivacyReadPlan;
use wallet_core::privacy::prepare::{PrepareStep, Prepared, ProofPreparation};
use wallet_core::privacy::readiness::HistoricalState;
use wallet_core::privacy::types::PrivacyState;
use wallet_core::send::maturity::{MaturityRefusal, MaturityScope};
use wallet_core::send::proof_relay::{self, FeeBound, PendingRelay};
use wallet_core::{rpc, Felt};
use zeroize::Zeroizing;

use super::config::{self, Paymaster};
use super::maturity::{self, MaturityAccess};
use super::proof_host::{preparation, proof_request, public_rpc, WalletProofHost, RPC_TIMEOUT_MS};
use super::proof_open::account_scope;
use super::proof_steps::{Strk20ProofError, Strk20ProofPurpose};
use super::spend_checks::{public_reads, token, PublicRead, Spend};
use super::spend_quote::{Frozen, PriceReads};
use super::spend_spender::{ReadHost, Spender};
use super::spend_types::{Strk20SpendError as Error, Strk20SpendKind, Strk20SpendStep as Step};
use super::types::{PrivacyError, PrivacyReply};
use crate::clock::ClockReading;
use crate::{felt, CoreError, NetworkId, WalletCore};

#[path = "spend_multisig.rs"]
mod multisig;
#[path = "spend_review.rs"]
mod review;
#[path = "spend_submission.rs"]
mod submission;
pub(super) use submission::settle_relay;

struct Request {
    id: u64,
    deadline: u64,
}

struct Checks {
    reads: VecDeque<PublicRead>,
    recipient_key: Option<Felt>,
}

#[derive(Clone, Copy)]
struct Candidate {
    pool_fee: u128,
    recipient_key: Option<Felt>,
}

enum Stage {
    Start,
    Chain(Request),
    Public {
        checks: Checks,
        read: PublicRead,
        request: Request,
    },
    Balances {
        plan: Box<PrivacyReadPlan>,
        recipient_key: Option<Felt>,
        deadline: u64,
    },
    Price {
        candidate: Candidate,
        reads: Box<PriceReads>,
        leg: PriceRequest,
        request: Request,
    },
    Quote {
        candidate: Candidate,
        token: Felt,
        bound: FeeBound,
        request: Request,
    },
    Review,
    Proving,
    RelayCheck(Box<submission::RelayCheck>),
    Execute {
        relay: PendingRelay,
        request: Request,
    },
    Closed,
}

struct State {
    stage: Stage,
    next_id: u64,
    read_namespace: u32,
    frozen: Option<Frozen>,
    review_balances: Option<PrivacyState>,
    activity_time_ms: u64,
    preparation: Option<ProofPreparation>,
}

impl State {
    fn request(&mut self, now: u64, timeout: u64) -> Request {
        self.next_id += 1;
        Request {
            id: self.next_id,
            deadline: now.saturating_add(timeout),
        }
    }

    fn close(&mut self) {
        self.stage = Stage::Closed;
        self.frozen = None;
        self.review_balances = None;
        self.preparation = None;
    }
}

#[derive(uniffi::Object)]
pub struct Strk20SpendSession {
    core: Weak<WalletCore>,
    spender: Spender,
    route: Route,
    scope: MaturityScope,
    paymaster: Paymaster,
    fallback: Felt,
    spend: Spend,
    maturity: MaturityAccess,
    state: Mutex<State>,
}

#[uniffi::export]
impl WalletCore {
    pub fn prepare_strk20_private_send(
        self: Arc<Self>,
        account_id: String,
        token_address: String,
        amount: String,
        recipient: String,
    ) -> Result<Arc<Strk20SpendSession>, Error> {
        Strk20SpendSession::open(
            &self,
            &account_id,
            &token_address,
            &amount,
            &recipient,
            Strk20SpendKind::PrivateSend,
        )
    }

    pub fn prepare_strk20_unshield(
        self: Arc<Self>,
        account_id: String,
        token_address: String,
        amount: String,
        recipient: String,
    ) -> Result<Arc<Strk20SpendSession>, Error> {
        Strk20SpendSession::open(
            &self,
            &account_id,
            &token_address,
            &amount,
            &recipient,
            Strk20SpendKind::Unshield,
        )
    }
}

#[uniffi::export]
impl Strk20SpendSession {
    /// Start the review with `PrivacyReply::Start`, then return the reply to each requested step.
    pub fn advance(&self, reply: PrivacyReply) -> Result<Step, Error> {
        let mut reply = TimedReply(Some(reply));
        let _file = maturity::lock_file();
        let mut state = self.state.lock().unwrap_or_else(|error| {
            let mut state = error.into_inner();
            state.close();
            state
        });
        let stage = std::mem::replace(&mut state.stage, Stage::Closed);
        let core = self.core.upgrade();
        if let Stage::Execute { relay, request } = stage {
            state.close();
            return Ok(self.settle(
                core.as_deref(),
                relay,
                request,
                reply,
                state.activity_time_ms,
            ));
        }
        let result = (|| {
            if matches!(stage, Stage::Closed) {
                return Err(PrivacyError::PlanClosed.into());
            }
            let core = core
                .as_ref()
                .filter(|core| self.current(core))
                .ok_or(PrivacyError::Locked)?;
            let now = core.now();
            reply.set_time(now.monotonic_ms);
            let step = match stage {
                Stage::Proving => {
                    let frozen = state
                        .frozen
                        .as_ref()
                        .filter(|terms| terms.live(&now))
                        .ok_or(Error::ReviewChanged)?;
                    let host = self.host(Some(frozen))?;
                    let step = state
                        .preparation
                        .as_mut()
                        .ok_or(Strk20ProofError::Refused)?
                        .advance(&host, reply.take())
                        .map_err(PrivacyError::from)?;
                    self.proof_step(&mut state, &now, step)
                }
                Stage::RelayCheck(check) => {
                    self.check_relay_reply(&mut state, core, &now, *check, reply)
                }
                _ => self.review_step(&mut state, core, &now, stage, reply),
            }?;
            if !matches!(step, Step::RelayExecute { .. }) && !self.current(core) {
                return Err(PrivacyError::Locked.into());
            }
            Ok(step)
        })();
        result.inspect_err(|_| state.close())
    }

    /// Consume the wallet-owned review once, after the user has approved the action and fee.
    /// The Unix timestamp is used only for the activity row. Deadlines use the wallet clock.
    pub fn confirm(&self, unix_ms: u64) -> Result<Step, Error> {
        let _file = maturity::lock_file();
        let mut state = self.state.lock().map_err(|_| PrivacyError::PlanClosed)?;
        if !matches!(state.stage, Stage::Review) {
            return Err(PrivacyError::OutOfOrder.into());
        }
        state.stage = Stage::Closed;
        state.activity_time_ms = unix_ms;
        let result = (|| {
            let core = self
                .core
                .upgrade()
                .filter(|core| self.current(core))
                .ok_or(PrivacyError::Locked)?;
            let now = core.now();
            let frozen = state
                .frozen
                .as_ref()
                .filter(|terms| terms.live(&now))
                .ok_or(Error::ReviewChanged)?;
            self.spend.check_recipient(&core, &self.spender)?;
            let claim = self
                .maturity
                .host()
                .live
                .claim(&self.scope)
                .ok_or_else(|| Strk20ProofError::from(MaturityRefusal::Unresolved))?;
            let mut prep = preparation(
                self.spender.account()?,
                &self.route,
                frozen.actions(&self.spend),
                HistoricalState::Registration,
                claim,
            )?;
            let step = prep
                .advance(
                    &self.host(Some(frozen))?,
                    PrivacyReply::Start {
                        now_ms: now.monotonic_ms,
                    },
                )
                .map_err(PrivacyError::from)?;
            state.preparation = Some(prep);
            self.proof_step(&mut state, &now, step)
        })();
        result.inspect_err(|_| state.close())
    }

    /// True when this call cancels an outstanding relay write whose outcome is unknown.
    pub fn cancel(&self) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dispatched = matches!(state.stage, Stage::Execute { .. });
        state.close();
        dispatched
    }
}

impl Strk20SpendSession {
    fn open(
        core: &Arc<WalletCore>,
        account_id: &str,
        token_address: &str,
        amount: &str,
        recipient: &str,
        kind: Strk20SpendKind,
    ) -> Result<Arc<Self>, Error> {
        let (acting, route, scope) = account_scope(core, account_id)?;
        let terms = (token_address, amount, recipient, kind);
        Self::open_for(core, Spender::Account(acting), route, scope, terms)
    }

    fn open_for(
        core: &Arc<WalletCore>,
        spender: Spender,
        route: Route,
        scope: MaturityScope,
        (token_address, amount, recipient, kind): (&str, &str, &str, Strk20SpendKind),
    ) -> Result<Arc<Self>, Error> {
        if !core.strk20_allows(kind.into()) {
            return Err(Strk20ProofError::Refused.into());
        }
        let network = spender.network();
        if network != NetworkId::Mainnet {
            return Err(PrivacyError::NotConfigured.into());
        }
        let paymaster = config::paymaster_for(network).ok_or(PrivacyError::NotConfigured)?;
        let fallback =
            felt::parse_non_zero(&paymaster.fee_asset).ok_or(PrivacyError::NotConfigured)?;
        token(network, fallback)?;
        let spend = Spend::new(
            core,
            &spender,
            &route,
            kind,
            token_address,
            amount,
            recipient,
        )?;
        // The configured fallback is the pool's canonical fee asset.
        if fallback != spend.strk {
            return Err(PrivacyError::NotConfigured.into());
        }
        Ok(Arc::new(Self {
            core: Arc::downgrade(core),
            spender,
            route,
            scope,
            paymaster,
            fallback,
            spend,
            maturity: MaturityAccess::new(core),
            state: Mutex::new(State {
                next_id: 1 << 40,
                read_namespace: 512,
                stage: Stage::Start,
                frozen: None,
                review_balances: None,
                activity_time_ms: 0,
                preparation: None,
            }),
        }))
    }

    fn current(&self, core: &WalletCore) -> bool {
        core.session_generation() == Some(self.spender.generation())
    }

    /// The signing proof host: a single-signer account's only.
    fn host(&self, frozen: Option<&Frozen>) -> Result<WalletProofHost<'_>, Error> {
        let acting = self.spender.account()?;
        Ok(WalletProofHost {
            core: &self.core,
            acting,
            maturity: &self.maturity,
            dapp_origin: None,
            keys: [
                Some((acting.account.address, self.spend.sender_key)),
                frozen
                    .and_then(|terms| terms.recipient_key)
                    .map(|key| (self.spend.recipient, key)),
            ]
            .into_iter()
            .flatten()
            .collect(),
        })
    }

    fn read_host(&self) -> ReadHost<'_> {
        ReadHost {
            core: &self.core,
            spender: &self.spender,
        }
    }

    fn proof_step(
        &self,
        state: &mut State,
        now: &ClockReading,
        step: PrepareStep,
    ) -> Result<Step, Error> {
        match step {
            PrepareStep::Gate => {
                let block = state
                    .preparation
                    .as_ref()
                    .and_then(ProofPreparation::gate_block)
                    .ok_or(Strk20ProofError::Refused)?;
                let terms = state
                    .frozen
                    .as_ref()
                    .filter(|terms| terms.live(now))
                    .ok_or(Error::ReviewChanged)?;
                let recipient_key = terms.recipient_key;
                self.next_public(
                    state,
                    now.monotonic_ms,
                    Checks {
                        reads: public_reads(&self.spend, Some(block)),
                        recipient_key,
                    },
                )
            }
            PrepareStep::Request(request) => {
                state.stage = Stage::Proving;
                let deadline = state
                    .preparation
                    .as_ref()
                    .and_then(ProofPreparation::deadline_ms)
                    .unwrap_or(u64::MAX);
                Ok(Step::Proof {
                    step: proof_request(request, now.monotonic_ms, deadline)?,
                })
            }
            PrepareStep::Proved(prepared) => {
                Ok(self.check_relay(state, now, prepared, submission::RelayRead::Fee))
            }
            PrepareStep::Failed { refusal } => Err(Strk20ProofError::from(refusal).into()),
            _ => Err(Strk20ProofError::Refused.into()),
        }
    }
}

/// Wipe a transport reply even when its step failed before a parser consumed it.
struct TimedReply(Option<PrivacyReply>);

impl TimedReply {
    fn set_time(&mut self, now: u64) {
        let Some(reply) = self.0.as_mut() else { return };
        match reply {
            PrivacyReply::Start { now_ms }
            | PrivacyReply::Http { now_ms, .. }
            | PrivacyReply::Rpc { now_ms, .. }
            | PrivacyReply::TransportFailure { now_ms, .. }
            | PrivacyReply::WaitElapsed { now_ms } => *now_ms = now,
        }
    }

    fn take(mut self) -> PrivacyReply {
        self.0
            .take()
            .unwrap_or(PrivacyReply::WaitElapsed { now_ms: 0 })
    }

    fn rpc(&self, request: &Request, now: u64) -> Result<&str, Error> {
        match &self.0 {
            Some(PrivacyReply::Rpc { id, body, .. })
                if *id == request.id && now < request.deadline =>
            {
                Ok(body)
            }
            _ => Err(Strk20ProofError::ServiceUnavailable.into()),
        }
    }

    fn http(&mut self, request: &Request, now: u64) -> Option<(u16, Zeroizing<Vec<u8>>)> {
        if now >= request.deadline {
            return None;
        }
        self.http_by_id(request.id)
    }

    fn http_by_id(&mut self, expected_id: u64) -> Option<(u16, Zeroizing<Vec<u8>>)> {
        match &mut self.0 {
            Some(PrivacyReply::Http {
                id, status, body, ..
            }) if *id == expected_id => Some((*status, Zeroizing::new(std::mem::take(body)))),
            _ => None,
        }
    }
}

impl Drop for TimedReply {
    fn drop(&mut self) {
        if let Some(PrivacyReply::Http { body, .. }) = &mut self.0 {
            zeroize::Zeroize::zeroize(body);
        }
    }
}
