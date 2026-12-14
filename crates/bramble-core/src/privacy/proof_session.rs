//! Mobile proof preparation for a wallet-owned account. The host relays requests; it never
//! supplies actions, endpoints, a signature, or a verdict for the wallet's pre-proof gate.

use std::sync::{Arc, Mutex, Weak};

use wallet_core::accounts::advisory::foreign_registration;
use wallet_core::privacy::config::Route;
use wallet_core::privacy::plan::PrivacyHost;
use wallet_core::privacy::prepare::{PrepareStep, ProofPreparation};
use wallet_core::privacy::proof::ReviewedAction;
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
use super::proof_host::{preparation, proof_request, public_rpc, WalletProofHost, RPC_TIMEOUT_MS};
use super::proof_steps::{Strk20Progress, Strk20ProofError, Strk20ProofPurpose, Strk20ProofStep};
use super::shield::{CheckedShield, Shield, ShieldChecks};
use super::types::{PrivacyError, PrivacyReply};
use crate::send::wallet_ext::PlanAccount;
use crate::wallet::WalletCore;
use crate::{felt, networks, NetworkId};

// Preparation owns a separate sequence starting at one.
const CHAIN_ID: u64 = 0;
const REGISTRATION_ID: u64 = 1 << 32;
const FEE_ID: u64 = REGISTRATION_ID + 1;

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
    SponsorQuote {
        checks: Box<ShieldChecks>,
        deadline: u64,
    },
    Closed,
}

struct State {
    preparation: Option<ProofPreparation>,
    claim: Option<LiveClaim>,
    checked: Option<CheckedShield>,
    sponsor_asked: bool,
    sponsorship: Option<super::sponsored_shield::Offer>,
    shield_read_id: u64,
    stage: Stage,
    pool_fee: u128,
}

impl State {
    fn close(&mut self) {
        self.stage = Stage::Closed;
        self.claim = None;
        self.sponsorship = None;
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
    pub(crate) dapp_origin: Option<String>,
    shield: Option<Arc<Shield>>,
    state: Mutex<State>,
}

#[uniffi::export]
impl Strk20ProofSession {
    /// Starts with `PrivacyReply::Start`, then takes the reply corresponding to each step.
    /// A terminal result or out-of-order reply closes the session.
    pub fn advance(&self, reply: PrivacyReply) -> Result<Strk20ProofStep, Strk20ProofError> {
        self.advance_with_time(reply, None)
    }

    /// Answers the sponsor quote with the current Unix time in milliseconds. All later
    /// expiration checks use the wallet's monotonic clock.
    pub fn answer_sponsor_quote(
        &self,
        reply: PrivacyReply,
        unix_ms: u64,
    ) -> Result<Strk20ProofStep, Strk20ProofError> {
        self.advance_with_time(reply, Some(unix_ms))
    }
}

impl Strk20ProofSession {
    fn advance_with_time(
        &self,
        mut reply: PrivacyReply,
        unix_ms: Option<u64>,
    ) -> Result<Strk20ProofStep, Strk20ProofError> {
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
                    .advance_current(&mut state, &core, reply, now, unix_ms)
                    .inspect_err(|_| state.close());
            }
        };
        if let PrivacyReply::Http { body, .. } = &mut reply {
            body.zeroize();
        }
        state.close();
        result
    }
}

#[uniffi::export]
impl Strk20ProofSession {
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
        let write = match shield {
            Some(_) => super::Strk20Write::Shield,
            None => super::Strk20Write::Register,
        };
        if !core.strk20_allows(write) {
            return Err(Strk20ProofError::Refused);
        }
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
            dapp_origin: None,
            shield: shield.map(Arc::new),
            state: Mutex::new(State {
                preparation,
                claim,
                checked: None,
                sponsor_asked: false,
                sponsorship: None,
                shield_read_id: 0,
                stage: Stage::Start,
                pool_fee: 0,
            }),
        }))
    }

    fn host(&self, checked: Option<CheckedShield>) -> WalletProofHost<'_> {
        let own = self
            .shield
            .as_ref()
            .map(|shield| (self.acting.account.address, shield.own_key));
        let recipient = self
            .shield
            .as_ref()
            .zip(checked.and_then(|checked| checked.recipient_key))
            .map(|(shield, key)| (shield.recipient, key));
        WalletProofHost {
            core: &self.core,
            acting: &self.acting,
            maturity: &self.maturity,
            dapp_origin: self.dapp_origin.as_deref(),
            keys: [own, recipient].into_iter().flatten().collect(),
        }
    }

    /// The viewing public key this wallet registers for the acting account in the route's pool,
    /// scoped as the proof job scopes it. Only the public x-coordinate leaves.
    fn own_pool_key(&self, host: &WalletProofHost<'_>) -> Result<Felt, Strk20ProofError> {
        let chain_id = &networks::info(self.acting.network).chain_id;
        let key = host
            .viewing_key(chain_id, &felt::canonical(&self.route.pool))
            .ok_or(PrivacyError::Locked)?;
        wallet_core::stark_public_key(&key)
            .ok()
            .and_then(|key| felt::parse_non_zero(&key))
            .ok_or(Strk20ProofError::RegistrationUnchecked)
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
        unix_ms: Option<u64>,
    ) -> Result<Strk20ProofStep, Strk20ProofError> {
        if unix_ms.is_some() && !matches!(state.stage, Stage::SponsorQuote { .. }) {
            if let PrivacyReply::Http { body, .. } = &mut reply {
                body.zeroize();
            }
            return Err(PrivacyError::OutOfOrder.into());
        }
        let host = self.host(state.checked);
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
                    Ok([key]) if foreign_registration(key, &self.own_pool_key(&host)?) => {
                        return Err(Strk20ProofError::OtherWallet)
                    }
                    Ok([_]) => return Err(Strk20ProofError::AlreadyRegistered),
                    _ => return Err(Strk20ProofError::RegistrationUnchecked),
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
                Stage::Fee { .. },
                PrivacyReply::Rpc { id: FEE_ID, .. }
                | PrivacyReply::TransportFailure { id: FEE_ID, .. },
            ) => {
                return Err(Strk20ProofError::ServiceUnavailable);
            }
            // The pool's key unread in time: the extension's `unchecked`, not a service error.
            (
                Stage::Registration { .. },
                PrivacyReply::Rpc {
                    id: REGISTRATION_ID,
                    ..
                }
                | PrivacyReply::TransportFailure {
                    id: REGISTRATION_ID,
                    ..
                },
            ) => return Err(Strk20ProofError::RegistrationUnchecked),
            (Stage::SponsorQuote { .. }, _) => {
                return self.sponsor_reply(state, core, reply, now, unix_ms)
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
                proof_request(request, now, deadline)
            }
            PrepareStep::Proved(prepared) => {
                let sponsorship = state.sponsorship.take();
                state.close();
                if let Some(shield) = &self.shield {
                    let checked = state.checked.ok_or(Strk20ProofError::Refused)?;
                    if let Some(quote) = sponsorship {
                        return Ok(Strk20ProofStep::SponsoredShieldReview {
                            plan: super::sponsored_shield::Strk20SponsoredShieldPlan::new(
                                core,
                                &self.acting,
                                &self.route,
                                shield.clone(),
                                checked,
                                prepared,
                                quote,
                            )?,
                        });
                    }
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
                        pool_fee_fri: state.pool_fee.to_string(),
                    })
                }
            }
            PrepareStep::Failed { refusal } => Err(refusal.into()),
            _ => Err(Strk20ProofError::Refused),
        }
    }
}
