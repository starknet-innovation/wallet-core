//! Mobile proof preparation for a wallet-owned account. The host relays requests; it never
//! supplies actions, endpoints, a signature, or a verdict for the wallet's pre-proof gate.

use std::sync::{Arc, Mutex, Weak};

use wallet_core::privacy::config::Route;
use wallet_core::privacy::job::{ProofInputs, ProofPurpose, ProofStep};
use wallet_core::privacy::prepare::{PrepareInputs, PrepareStep, ProofPreparation};
use wallet_core::privacy::proof::{ProofLimits, ProofSigner, ReviewedAction};
use wallet_core::privacy::readiness::HistoricalState;
use wallet_core::privacy::{self, FeeAnswer};
use wallet_core::send::judge;
use wallet_core::send::maturity::{LiveClaim, MaturityRefusal, MaturityScope};
use wallet_core::send::plan_probe::GET_PUBLIC_KEY;
use wallet_core::send::rpc_bodies;
use wallet_core::{rpc, Felt};
use zeroize::Zeroize;

use super::config;

#[path = "proof_shield.rs"]
mod proof_shield;
use super::maturity::{self, MaturityAccess};
use super::proof_steps::{Strk20Progress, Strk20ProofError, Strk20ProofPurpose, Strk20ProofStep};
use super::shield::{CheckedShield, Shield, ShieldChecks};
use super::types::{PrivacyError, PrivacyReply};
use crate::send::wallet_ext::PlanAccount;
use crate::strk20::{MAINNET_PROVER, STRK20_MATURITY, STRK20_PROVER_RETRY};
use crate::wallet::WalletCore;
use crate::{felt, networks, NetworkId};
use proof_shield::WalletProofHost;

// Preparation owns a separate sequence starting at one.
const CHAIN_ID: u64 = 0;
const REGISTRATION_ID: u64 = 1 << 32;
const FEE_ID: u64 = REGISTRATION_ID + 1;
const RPC_TIMEOUT_MS: u64 = 30_000;

enum Stage {
    Start,
    Chain {
        deadline: u64,
    },
    Preparing,
    Registration {
        deadline: u64,
    },
    Fee {
        deadline: u64,
    },
    Shield {
        checks: Box<ShieldChecks>,
        deadline: u64,
    },
    Closed,
}

struct State {
    preparation: Option<ProofPreparation>,
    claim: Option<LiveClaim>,
    checked: Option<CheckedShield>,
    shield_read_id: u64,
    stage: Stage,
    pool_fee: u128,
}

impl State {
    fn close(&mut self) {
        self.stage = Stage::Closed;
        self.claim = None;
        if let Some(mut preparation) = self.preparation.take() {
            preparation.close();
        }
    }
}

/// One proof preparation, bound to an unlocked generation and a vault record. A completed
/// session hands its scope claim to the transfer review. Dismissal must cancel the current object.
#[derive(uniffi::Object)]
pub struct Strk20ProofSession {
    core: Weak<WalletCore>,
    acting: PlanAccount,
    route: Route,
    maturity: MaturityAccess,
    shield: Option<Arc<Shield>>,
    state: Mutex<State>,
}

#[uniffi::export]
impl Strk20ProofSession {
    /// Starts with `PrivacyReply::Start`, then takes the reply corresponding to each step.
    /// A terminal result or out-of-order reply closes the session.
    pub fn advance(&self, mut reply: PrivacyReply) -> Result<Strk20ProofStep, Strk20ProofError> {
        let _file = maturity::lock_file();
        let mut state = self.state.lock().unwrap_or_else(|poisoned| {
            let mut state = poisoned.into_inner();
            state.close();
            state
        });
        let core = self.core.upgrade().filter(|core| self.current(core));
        let result = match (&state.stage, core) {
            (Stage::Closed, _) => Err(PrivacyError::PlanClosed.into()),
            (_, None) => Err(PrivacyError::Locked.into()),
            (_, Some(core)) => {
                let now = core.now().monotonic_ms;
                return self
                    .advance_current(&mut state, &core, reply, now)
                    .inspect_err(|_| state.close());
            }
        };
        if let PrivacyReply::Http { body, .. } = &mut reply {
            body.zeroize();
        }
        state.close();
        result
    }

    /// Latest preparation phase and retry round, once the maturity check starts.
    pub fn progress(&self) -> Option<Strk20Progress> {
        self.state
            .lock()
            .ok()?
            .preparation
            .as_ref()?
            .progress()
            .map(Into::into)
    }

    /// Cancels the preparation and releases its scope claim. Idempotent.
    pub fn cancel(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .close();
    }
}

impl Strk20ProofSession {
    pub(super) fn open(
        core: &Arc<WalletCore>,
        acting: PlanAccount,
        route: Route,
        scope: &MaturityScope,
        shield: Option<Shield>,
    ) -> Result<Arc<Self>, Strk20ProofError> {
        // This is the only bundled prover route.
        if acting.network != NetworkId::Mainnet {
            return Err(PrivacyError::NotConfigured.into());
        }
        let maturity = MaturityAccess::new(core);
        let claim = maturity
            .host()
            .live
            .claim(scope)
            .ok_or(MaturityRefusal::Unresolved)?;
        let (preparation, claim) = if shield.is_some() {
            (None, Some(claim))
        } else {
            (
                Some(preparation(
                    &acting,
                    &route,
                    vec![ReviewedAction::Register],
                    HistoricalState::Registration,
                    claim,
                )?),
                None,
            )
        };
        Ok(Arc::new(Self {
            core: Arc::downgrade(core),
            acting,
            route,
            maturity,
            shield: shield.map(Arc::new),
            state: Mutex::new(State {
                preparation,
                claim,
                checked: None,
                shield_read_id: 0,
                stage: Stage::Start,
                pool_fee: 0,
            }),
        }))
    }

    fn current(&self, core: &WalletCore) -> bool {
        core.session_generation() == Some(self.acting.generation)
    }

    fn advance_current(
        &self,
        state: &mut State,
        core: &Arc<WalletCore>,
        mut reply: PrivacyReply,
        now: u64,
    ) -> Result<Strk20ProofStep, Strk20ProofError> {
        let host = WalletProofHost::new(
            self,
            state.checked.and_then(|checked| checked.recipient_key),
        );
        let step = match (&state.stage, &reply) {
            (Stage::Start, PrivacyReply::Start { .. }) => {
                let deadline = now.saturating_add(RPC_TIMEOUT_MS);
                state.stage = Stage::Chain { deadline };
                return Ok(public_rpc(
                    CHAIN_ID,
                    rpc::chain_id_request(CHAIN_ID),
                    Strk20ProofPurpose::ChainId,
                    deadline,
                ));
            }
            (
                Stage::Chain { deadline },
                PrivacyReply::Rpc {
                    id: CHAIN_ID, body, ..
                },
            ) if now < *deadline => {
                match rpc::verify_chain_id(body, CHAIN_ID, self.acting.network) {
                    Ok(true) if self.shield.is_some() => {
                        return self.check_shield(state, core, now)
                    }
                    Ok(true) => state
                        .preparation
                        .as_mut()
                        .ok_or(Strk20ProofError::Refused)?
                        .advance(&host, PrivacyReply::Start { now_ms: now }),
                    Ok(false) => return Err(Strk20ProofError::WrongChain),
                    Err(_) => return Err(Strk20ProofError::ServiceUnavailable),
                }
            }
            (
                Stage::Registration { deadline },
                PrivacyReply::Rpc {
                    id: REGISTRATION_ID,
                    body,
                    ..
                },
            ) if now < *deadline => {
                match judge::call_felts(judge::answer(body, REGISTRATION_ID)).as_deref() {
                    Ok([key]) if *key == Felt::ZERO => {}
                    Ok([_]) => return Err(Strk20ProofError::AlreadyRegistered),
                    _ => return Err(Strk20ProofError::ServiceUnavailable),
                }
                let deadline = now.saturating_add(RPC_TIMEOUT_MS);
                state.stage = Stage::Fee { deadline };
                return Ok(public_rpc(
                    FEE_ID,
                    privacy::pool_fee_request(FEE_ID, &self.route.pool_address),
                    Strk20ProofPurpose::PoolFee,
                    deadline,
                ));
            }
            (
                Stage::Fee { deadline },
                PrivacyReply::Rpc {
                    id: FEE_ID, body, ..
                },
            ) if now < *deadline => {
                state.pool_fee = match privacy::judge_pool_fee(
                    body,
                    FEE_ID,
                    config::routing().limits.max_pool_fee,
                ) {
                    FeeAnswer::Fee(fee) => fee,
                    FeeAnswer::Retryable => return Err(Strk20ProofError::RateLimited),
                    FeeAnswer::Failed => return Err(Strk20ProofError::ServiceUnavailable),
                };
                state
                    .preparation
                    .as_mut()
                    .ok_or(Strk20ProofError::Refused)?
                    .gate_passed(&host)
            }
            (
                Stage::Chain { .. },
                PrivacyReply::Rpc { id: CHAIN_ID, .. }
                | PrivacyReply::TransportFailure { id: CHAIN_ID, .. },
            )
            | (
                Stage::Registration { .. },
                PrivacyReply::Rpc {
                    id: REGISTRATION_ID,
                    ..
                }
                | PrivacyReply::TransportFailure {
                    id: REGISTRATION_ID,
                    ..
                },
            )
            | (
                Stage::Fee { .. },
                PrivacyReply::Rpc { id: FEE_ID, .. }
                | PrivacyReply::TransportFailure { id: FEE_ID, .. },
            ) => {
                return Err(Strk20ProofError::ServiceUnavailable);
            }
            (Stage::Shield { .. }, _) => return self.shield_reply(state, core, reply, now),
            (Stage::Preparing, _) => {
                match &mut reply {
                    PrivacyReply::Start { now_ms }
                    | PrivacyReply::WaitElapsed { now_ms }
                    | PrivacyReply::Http { now_ms, .. }
                    | PrivacyReply::Rpc { now_ms, .. }
                    | PrivacyReply::TransportFailure { now_ms, .. } => *now_ms = now,
                }
                state
                    .preparation
                    .as_mut()
                    .ok_or(Strk20ProofError::Refused)?
                    .advance(&host, reply)
            }
            _ => {
                if let PrivacyReply::Http { body, .. } = &mut reply {
                    body.zeroize();
                }
                return Err(PrivacyError::OutOfOrder.into());
            }
        }
        .map_err(PrivacyError::from)?;
        if !self.current(core) {
            return Err(PrivacyError::Locked.into());
        }
        self.next(state, core, step, now)
    }

    fn next(
        &self,
        state: &mut State,
        core: &Arc<WalletCore>,
        step: PrepareStep,
        now: u64,
    ) -> Result<Strk20ProofStep, Strk20ProofError> {
        match step {
            PrepareStep::Gate if self.shield.is_some() => self.check_shield(state, core, now),
            PrepareStep::Gate => {
                let deadline = now.saturating_add(RPC_TIMEOUT_MS);
                state.stage = Stage::Registration { deadline };
                let body = rpc_bodies::call(
                    REGISTRATION_ID,
                    &self.route.pool,
                    &felt::parse(GET_PUBLIC_KEY).ok_or(Strk20ProofError::Refused)?,
                    &[self.acting.account.address],
                );
                Ok(public_rpc(
                    REGISTRATION_ID,
                    body,
                    Strk20ProofPurpose::Registration,
                    deadline,
                ))
            }
            PrepareStep::Request(request) => {
                state.stage = Stage::Preparing;
                let deadline = state
                    .preparation
                    .as_ref()
                    .and_then(ProofPreparation::deadline_ms)
                    .unwrap_or(u64::MAX);
                match request {
                    ProofStep::Post {
                        id,
                        url,
                        body,
                        purpose,
                    } => {
                        let timeout = if purpose == ProofPurpose::Prove {
                            STRK20_PROVER_RETRY.request_timeout_ms
                        } else {
                            config::routing().limits.discovery_budget_ms
                        };
                        Ok(Strk20ProofStep::Post {
                            id,
                            url,
                            body: body.to_vec(),
                            purpose: purpose.into(),
                            deadline_ms: deadline.min(now.saturating_add(timeout)),
                            max_response_bytes: privacy::MAX_RESPONSE_BYTES as u64,
                        })
                    }
                    ProofStep::Rpc { id, body, purpose } => Ok(public_rpc(
                        id,
                        body,
                        purpose.into(),
                        deadline.min(now.saturating_add(RPC_TIMEOUT_MS)),
                    )),
                    ProofStep::Wait { delay_ms } => Ok(Strk20ProofStep::Wait { delay_ms }),
                    _ => Err(Strk20ProofError::Refused),
                }
            }
            PrepareStep::Proved(prepared) => {
                state.close();
                if let Some(shield) = &self.shield {
                    let checked = state.checked.ok_or(Strk20ProofError::Refused)?;
                    Ok(Strk20ProofStep::ShieldReview {
                        plan: super::proof_submission::shield_plan(
                            core,
                            prepared,
                            &self.acting,
                            &self.route,
                            shield.clone(),
                            checked,
                        )?,
                    })
                } else {
                    Ok(Strk20ProofStep::Review {
                        plan: super::proof_submission::registration_plan(
                            core,
                            prepared,
                            state.pool_fee,
                            &self.acting,
                            self.route.pool,
                        )?,
                    })
                }
            }
            PrepareStep::Failed { refusal } => Err(refusal.into()),
            _ => Err(Strk20ProofError::Refused),
        }
    }
}

fn public_rpc(
    id: u64,
    body: String,
    purpose: Strk20ProofPurpose,
    deadline_ms: u64,
) -> Strk20ProofStep {
    Strk20ProofStep::Rpc {
        id,
        body,
        purpose,
        deadline_ms,
        max_response_bytes: rpc::MAX_RESPONSE_BYTES as u64,
    }
}

fn preparation(
    acting: &PlanAccount,
    route: &Route,
    actions: Vec<ReviewedAction>,
    historical: HistoricalState,
    claim: LiveClaim,
) -> Result<ProofPreparation, Strk20ProofError> {
    let limits = &config::routing().limits;
    let inputs = PrepareInputs {
        job: ProofInputs {
            account: acting.account.address,
            signer: ProofSigner::Key(acting.account.public_key),
            actions,
            proving_block: 0,
            route: route.clone(),
            prover_url: MAINNET_PROVER.into(),
            anonymizer: None,
            limits: ProofLimits::CEILING,
            max_notes: limits.discovered_notes,
            retry: STRK20_PROVER_RETRY,
        },
        maturity: STRK20_MATURITY,
        proof_request_ms: 120_000,
        proving_ms: 180_000,
        rounds: limits.max_service_attempts,
        historical: Some(historical),
        simulate: false,
    };
    Ok(ProofPreparation::new(
        networks::info(acting.network),
        inputs,
        Some(claim),
    )?)
}
