//! Mobile proof preparation for a wallet-owned account. The host relays requests; it never
//! supplies actions, endpoints, a signature, or a verdict for the wallet's pre-proof gate.

use std::sync::{Arc, Mutex, Weak};

use wallet_core::privacy::config::Route;
use wallet_core::privacy::job::{ProofHost, ProofInputs, ProofPurpose, ProofStep};
use wallet_core::privacy::plan::PrivacyHost;
use wallet_core::privacy::prepare::{PrepareHost, PrepareInputs, PrepareStep, ProofPreparation};
use wallet_core::privacy::proof::{ProofLimits, ProofSigner, ReviewedAction};
use wallet_core::privacy::readiness::HistoricalState;
use wallet_core::privacy::{self, FeeAnswer};
use wallet_core::send::judge;
use wallet_core::send::maturity::{MaturityHost, MaturityRefusal, MaturityScope};
use wallet_core::send::maturity_store::release_pending_write;
use wallet_core::send::plan_probe::GET_PUBLIC_KEY;
use wallet_core::send::rpc_bodies;
use wallet_core::send::types::SignRefusal;
use wallet_core::{rpc, Felt, SecretFelt, StarkSignature};
use zeroize::Zeroize;

use super::config;
use super::maturity::{self, MaturityAccess};
use super::proof_steps::{Strk20Progress, Strk20ProofError, Strk20ProofPurpose, Strk20ProofStep};
use super::types::{PrivacyError, PrivacyReply};
use crate::send::types::SendError;
use crate::send::wallet_ext::{PlanAccount, Use};
use crate::strk20::{MAINNET_PROVER, STRK20_MATURITY, STRK20_PROVER_RETRY};
use crate::wallet::WalletCore;
use crate::{felt, networks, CoreError, NetworkId};

// Preparation owns a separate sequence starting at one.
const CHAIN_ID: u64 = 0;
const REGISTRATION_ID: u64 = 1 << 32;
const FEE_ID: u64 = REGISTRATION_ID + 1;
const RPC_TIMEOUT_MS: u64 = 30_000;

enum Stage {
    Start,
    Chain { deadline: u64 },
    Preparing,
    Registration { deadline: u64 },
    Fee { deadline: u64 },
    Closed,
}

struct State {
    preparation: ProofPreparation,
    stage: Stage,
    pool_fee: u128,
}

impl State {
    fn close(&mut self) {
        self.stage = Stage::Closed;
        self.preparation.close();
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
    state: Mutex<State>,
}

fn account_scope(
    core: &WalletCore,
    account_id: &str,
) -> Result<(PlanAccount, Route, MaturityScope), PrivacyError> {
    let acting = core
        .plan_account_for(account_id, Use::Sign)
        .map_err(|error| match error {
            SendError::Locked => PrivacyError::Locked,
            _ => PrivacyError::UnknownAccount,
        })?;
    if acting.device.is_some() {
        return Err(PrivacyError::LedgerAccount);
    }
    // Use the bundled route for proofs. The discovery override belongs to the read plan.
    let route = privacy::config::route_for(&config::routing().routes, acting.network)
        .cloned()
        .ok_or(PrivacyError::NotConfigured)?;
    let scope = MaturityScope::of(acting.network, &acting.account.address, route.pool)
        .ok_or(PrivacyError::UnknownAccount)?;
    Ok((acting, route, scope))
}

#[uniffi::export]
impl WalletCore {
    /// Prepares a registration of this account's scoped viewing public key. Run it after the
    /// person starts activation, then show and confirm the resulting transfer review.
    pub fn prepare_strk20_registration(
        self: Arc<Self>,
        account_id: String,
    ) -> Result<Arc<Strk20ProofSession>, Strk20ProofError> {
        let (acting, route, scope) = account_scope(&self, &account_id)?;
        // This is the only bundled prover route.
        if acting.network != NetworkId::Mainnet {
            return Err(PrivacyError::NotConfigured.into());
        }
        let limits = &config::routing().limits;
        let inputs = PrepareInputs {
            job: ProofInputs {
                account: acting.account.address,
                signer: ProofSigner::Key(acting.account.public_key),
                actions: vec![ReviewedAction::Register],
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
            historical: Some(HistoricalState::Registration),
            simulate: false,
        };
        let maturity = MaturityAccess::new(&self);
        let claim = maturity
            .host()
            .live
            .claim(&scope)
            .ok_or(MaturityRefusal::Unresolved)?;
        let preparation =
            ProofPreparation::new(networks::info(acting.network), inputs, Some(claim))?;
        Ok(Arc::new(Strk20ProofSession {
            core: Arc::downgrade(&self),
            acting,
            route,
            maturity,
            state: Mutex::new(State {
                preparation,
                stage: Stage::Start,
                pool_fee: 0,
            }),
        }))
    }

    /// Call only after the person confirms that an earlier private transaction may still land.
    /// Returns whether a journal entry was cleared. A live preparation or send refuses this.
    pub fn unlock_strk20_pending_write(
        &self,
        account_id: String,
    ) -> Result<bool, Strk20ProofError> {
        let _file = maturity::lock_file();
        let (acting, _, scope) = account_scope(self, &account_id)?;
        let access = MaturityAccess::new(self);
        let host = access.host();
        self.with_session(false, |_| {
            if self.lock_epoch.load(std::sync::atomic::Ordering::SeqCst) != acting.generation {
                return Err(CoreError::Locked);
            }
            Ok(release_pending_write(host.storage, host.live, &scope))
        })
        .map_err(|_| PrivacyError::Locked)?
        .map_err(Into::into)
    }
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
        let host = WalletProofHost(self);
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
                    Ok(true) => state
                        .preparation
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
                state.preparation.gate_passed(&host)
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
            (Stage::Preparing, _) => {
                match &mut reply {
                    PrivacyReply::Start { now_ms }
                    | PrivacyReply::WaitElapsed { now_ms }
                    | PrivacyReply::Http { now_ms, .. }
                    | PrivacyReply::Rpc { now_ms, .. }
                    | PrivacyReply::TransportFailure { now_ms, .. } => *now_ms = now,
                }
                state.preparation.advance(&host, reply)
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
                let deadline = state.preparation.deadline_ms().unwrap_or(u64::MAX);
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

struct WalletProofHost<'a>(&'a Strk20ProofSession);

impl PrivacyHost for WalletProofHost<'_> {
    fn viewing_key(&self, chain_id: &str, pool_address: &str) -> Option<SecretFelt> {
        self.0
            .core
            .upgrade()?
            .plan_viewing_key(
                self.0.acting.generation,
                &self.0.acting.account_id,
                chain_id,
                pool_address,
            )
            .ok()
    }
}

impl ProofHost for WalletProofHost<'_> {
    fn sign(&self, hash: &Felt) -> Result<StarkSignature, SignRefusal> {
        self.0
            .core
            .upgrade()
            .ok_or(SignRefusal::Locked)?
            .plan_sign(
                self.0.acting.generation,
                &self.0.acting.account_id,
                hash,
                false,
            )
            .map_err(|error| match error {
                CoreError::Locked | CoreError::NoWallet => SignRefusal::Locked,
                _ => SignRefusal::Failed,
            })
    }
}

impl PrepareHost for WalletProofHost<'_> {
    fn maturity(&self) -> Option<MaturityHost<'_>> {
        Some(self.0.maturity.host())
    }
}
