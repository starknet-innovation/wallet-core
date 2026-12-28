//! The Shadow accounts view's sweep (the extension's `prepareShadowSweep` and
//! `submitShadowSweep`, `strk20-shadow-sweep.ts`, behind `wallet.strk20PrepareShadowSweep`): one
//! `OPEN` transfer to the account per tracked token the shadow account holds, then a call-less
//! `shadow_account_invoke` collecting `all`, which settles every balance back into private notes.
//!
//! Order: the shadow account's balances at exactly the swept nonce (`ShadowBalanceRead`, as the
//! view reads them); the batch and its batch rule; the account's private balances (registration,
//! and the STRK the relay fee comes from); then the dapp private invoke's own machinery
//! (`PrivateInvoke`: chain, pool fee, relay quote, review, and after confirmation the proof, the
//! journaled relay handoff and the activity row), run as the wallet's own invoke. Before the review
//! is returned the fee is checked against the private balance and a scan-window nonce is recorded
//! in the vault, fail closed, so the record stays the complete list of used nonces. Always relayed;
//! mainnet single-signer software accounts only.

use std::sync::{Arc, Mutex, PoisonError, Weak};

use wallet_core::dapp::request::is_shadow_dapp_name;
use wallet_core::js::felt::address_text;
use wallet_core::privacy::types::{PrivacyRegistration, PrivacyStep as CoreStep, PrivateBalance};
use wallet_core::send::invoke::activity_origin;
use wallet_core::send::u256::U256;
use wallet_core::Felt;

use super::config;
use super::plan::PrivacyReadPlan;
use super::private_invoke::{set_time, InvokeStep, PrivateInvoke, Strk20InvokeFee};
use super::proof_host::RPC_TIMEOUT_MS;
use super::shadow::{open_scope_read, record_scope, refused};
use super::shadow_balances::Strk20ShadowBalanceStep;
use super::types::PrivacyReply;
use crate::dapp::strk20_batch;
use crate::dapp::strk20_invoke_request::InvokeRequest;
use crate::portfolio::model::TokenConfig;
use crate::portfolio::tokens::TokenPreferences;
use crate::rpc_request::RpcResponse;
use crate::send::wallet_ext::PlanAccount;
use crate::strk20::MAINNET_ANONYMIZER;
use crate::vault_rules::is_wallet_origin;
use crate::{felt, CoreError, NetworkId, WalletCore};

#[path = "shadow_sweep_batch.rs"]
mod batch;
use batch::held;
pub(crate) use batch::{
    sweep_request, HOLDS_NO_TRACKED_TOKEN, INSUFFICIENT_PRIVATE_BALANCE, INVALID_REQUEST,
    NOT_REGISTERED, PREPARATION_FAILED,
};
pub use batch::{Strk20ShadowSweepReview, Strk20ShadowSweepStep};

enum Phase {
    Shadow(Box<super::shadow_balances::ShadowBalanceRead>),
    Balance {
        plan: Arc<PrivacyReadPlan>,
        request: InvokeRequest,
        held: Vec<String>,
        deadline: u64,
    },
    Invoke {
        invoke: Box<PrivateInvoke>,
        held: Vec<String>,
        /// The private balances the relay fee is checked against.
        balances: Vec<PrivateBalance>,
    },
    Closed,
}

struct Sweep {
    acting: PlanAccount,
    pool: Felt,
    origin: String,
    label: String,
    nonce: Felt,
    /// Whether the scope already records `nonce`.
    recorded: bool,
    tokens: Vec<TokenConfig>,
    phase: Phase,
}

/// One sweep, bound to the session it was prepared in: a lock ends it, except that the answer to
/// a relay write already handed off is still recorded. Single use.
#[derive(uniffi::Object)]
pub struct Strk20ShadowSweep {
    core: Weak<WalletCore>,
    sweep: Mutex<Sweep>,
}

#[uniffi::export]
impl WalletCore {
    /// Opens the sweep of one recorded shadow account (`wallet.strk20PrepareShadowSweep`) of an
    /// unlocked mainnet software account: `origin` and `label` name its scope, `nonce` (`0x` hex)
    /// the shadow account, recorded or in the 16-nonce scan window; `preferences` the tracked
    /// tokens. Always relayed: the fee comes from the private STRK balance. Refusals carry the
    /// extension's text in `InvalidInput` ("Invalid shadow account sweep request", "shadow
    /// account scope not recorded", "shadow account anonymizer changed", "Shadow account sweep
    /// preparation failed"); a Ledger or multisig account, or another network, is the last.
    /// Refused before any read ("unsupported STRK20 action") while this core cannot send
    /// privately.
    pub fn prepare_strk20_shadow_sweep(
        self: Arc<Self>,
        account_id: String,
        origin: String,
        label: String,
        nonce: String,
        preferences: Arc<TokenPreferences>,
    ) -> Result<Arc<Strk20ShadowSweep>, CoreError> {
        // A sweep spends from the private balance (open notes, a shadow invoke): a private send.
        self.require_strk20(super::Strk20Write::SendPrivately)?;
        let nonce = strk20_batch::strk20_felt(&nonce)
            .filter(|_| is_wallet_origin(&origin) && is_shadow_dapp_name(&label))
            .ok_or_else(|| refused(INVALID_REQUEST))?;
        let opened = open_scope_read(
            &self,
            &account_id,
            (&origin, &label),
            Some(&[nonce]),
            &preferences,
            PREPARATION_FAILED,
        )?;
        // Shadow invokes stay mainnet-only (#335).
        if opened.acting.network != NetworkId::Mainnet {
            return Err(refused(PREPARATION_FAILED));
        }
        Ok(Arc::new(Strk20ShadowSweep {
            core: Arc::downgrade(&self),
            sweep: Mutex::new(Sweep {
                pool: opened.route.pool,
                recorded: opened.recorded.contains(&nonce),
                acting: opened.acting,
                origin,
                label,
                nonce,
                tokens: opened.tokens,
                phase: Phase::Shadow(Box::new(opened.read)),
            }),
        }))
    }
}

#[uniffi::export]
impl Strk20ShadowSweep {
    /// The first step: the shadow account's balance read.
    pub fn start(&self) -> Result<Strk20ShadowSweepStep, CoreError> {
        self.step(|sweep, core| match &mut sweep.phase {
            Phase::Shadow(read) => {
                let step = read.start();
                sweep.on_shadow(core, step)
            }
            _ => sweep.fail(PREPARATION_FAILED),
        })
    }

    /// Every reply to the last `ShadowRead`, by request id.
    pub fn answer_shadow_read(
        &self,
        responses: Vec<RpcResponse>,
    ) -> Result<Strk20ShadowSweepStep, CoreError> {
        self.step(|sweep, core| match &mut sweep.phase {
            Phase::Shadow(read) => {
                let step = read.answer(&responses);
                sweep.on_shadow(core, step)
            }
            _ => sweep.fail(PREPARATION_FAILED),
        })
    }

    /// The reply to the last `BalanceRead`, `Prepare`, `RelayQuote` or `RelayExecute`.
    pub fn advance(&self, reply: PrivacyReply) -> Result<Strk20ShadowSweepStep, CoreError> {
        self.step(|sweep, core| sweep.advance(core, reply))
    }

    /// Consumes the review once, after the person approved the sweep and fee. `unix_ms` is the
    /// host's Unix time, for the activity row only.
    pub fn confirm(&self, unix_ms: u64) -> Result<Strk20ShadowSweepStep, CoreError> {
        self.step(|sweep, core| match &mut sweep.phase {
            Phase::Invoke { invoke, .. } => {
                let step = invoke.confirm(core, unix_ms);
                sweep.on_invoke(core, step)
            }
            _ => sweep.fail(PREPARATION_FAILED),
        })
    }

    /// Ends the sweep. True when it cancels a relay write whose outcome is unknown.
    pub fn cancel(&self) -> bool {
        let mut sweep = self.sweep.lock().unwrap_or_else(PoisonError::into_inner);
        let dispatched = sweep.dispatched();
        sweep.phase = Phase::Closed;
        dispatched
    }
}

impl Strk20ShadowSweep {
    fn step(
        &self,
        f: impl FnOnce(&mut Sweep, &Arc<WalletCore>) -> Strk20ShadowSweepStep,
    ) -> Result<Strk20ShadowSweepStep, CoreError> {
        let mut sweep = self.sweep.lock().unwrap_or_else(|poisoned| {
            let mut sweep = poisoned.into_inner();
            sweep.phase = Phase::Closed;
            sweep
        });
        // A relay write already handed off still settles as unknown, never as refused, whatever
        // call ends the sweep. Its only step left records the relay's answer, which needs no
        // session: the write may land after a lock too.
        let dispatched = sweep.dispatched();
        let core = self.core.upgrade();
        let current = core.as_ref().filter(|core| {
            dispatched || core.session_generation() == Some(sweep.acting.generation)
        });
        let Some(core) = current else {
            sweep.phase = Phase::Closed;
            return if dispatched {
                Ok(Strk20ShadowSweepStep::OutcomeUnknown)
            } else {
                Err(CoreError::Locked)
            };
        };
        Ok(match f(&mut sweep, core) {
            Strk20ShadowSweepStep::Failed { .. } if dispatched => {
                Strk20ShadowSweepStep::OutcomeUnknown
            }
            step => step,
        })
    }
}

impl Sweep {
    fn dispatched(&self) -> bool {
        matches!(&self.phase, Phase::Invoke { invoke, .. } if invoke.dispatched())
    }

    fn fail(&mut self, error: &str) -> Strk20ShadowSweepStep {
        self.phase = Phase::Closed;
        Strk20ShadowSweepStep::Failed {
            error: error.into(),
        }
    }

    fn on_shadow(
        &mut self,
        core: &Arc<WalletCore>,
        step: Strk20ShadowBalanceStep,
    ) -> Strk20ShadowSweepStep {
        let balances = match step {
            Strk20ShadowBalanceStep::Read { requests, delay_ms } => {
                return Strk20ShadowSweepStep::ShadowRead { requests, delay_ms }
            }
            Strk20ShadowBalanceStep::Failed { error } => return self.fail(&error),
            Strk20ShadowBalanceStep::Done { balances } => balances,
        };
        let held = held(&balances, self.nonce, &self.tokens);
        if held.is_empty() {
            return self.fail(HOLDS_NO_TRACKED_TOKEN);
        }
        let addresses: Option<Vec<Felt>> = held.iter().map(|t| felt::parse(&t.address)).collect();
        let request = match addresses.ok_or(PREPARATION_FAILED).and_then(|tokens| {
            sweep_request(
                self.acting.account.address,
                &tokens,
                &self.label,
                self.nonce,
            )
        }) {
            Ok(request) => request,
            Err(error) => return self.fail(error),
        };
        let Ok(plan) = core.prepare_privacy_disclosure(self.acting.account_id.clone(), None, None)
        else {
            return self.fail(PREPARATION_FAILED);
        };
        self.phase = Phase::Balance {
            plan,
            request,
            held: held.into_iter().map(|t| t.symbol).collect(),
            deadline: 0,
        };
        let now = core.now().monotonic_ms;
        self.advance(core, PrivacyReply::Start { now_ms: now })
    }

    fn advance(
        &mut self,
        core: &Arc<WalletCore>,
        mut reply: PrivacyReply,
    ) -> Strk20ShadowSweepStep {
        let now = core.now().monotonic_ms;
        set_time(&mut reply, now);
        match std::mem::replace(&mut self.phase, Phase::Closed) {
            Phase::Balance {
                plan,
                request,
                held,
                deadline,
            } if deadline == 0 || now < deadline => {
                let step = match plan.advance_core(reply) {
                    Ok(step) => step,
                    Err(_) => return self.fail(PREPARATION_FAILED),
                };
                let timeout = match &step {
                    CoreStep::Finished { state } => {
                        if state.registration != PrivacyRegistration::Registered {
                            return self.fail(NOT_REGISTERED);
                        }
                        let balances = state.balances.clone();
                        return self.start_invoke(core, request, held, balances);
                    }
                    CoreStep::Rpc { .. } => RPC_TIMEOUT_MS,
                    CoreStep::Post { .. } => config::routing().limits.discovery_budget_ms,
                    CoreStep::Wait { delay_ms } => RPC_TIMEOUT_MS + u64::from(*delay_ms),
                    _ => return self.fail(PREPARATION_FAILED),
                };
                let deadline = now.saturating_add(timeout);
                self.phase = Phase::Balance {
                    plan,
                    request,
                    held,
                    deadline,
                };
                Strk20ShadowSweepStep::BalanceRead {
                    step: step.into(),
                    deadline_ms: deadline,
                }
            }
            Phase::Invoke {
                mut invoke,
                held,
                balances,
            } => {
                let step = invoke.advance(core, &self.origin, reply);
                self.phase = Phase::Invoke {
                    invoke,
                    held,
                    balances,
                };
                self.on_invoke(core, step)
            }
            _ => self.fail(PREPARATION_FAILED),
        }
    }

    fn start_invoke(
        &mut self,
        core: &Arc<WalletCore>,
        request: InvokeRequest,
        held: Vec<String>,
        balances: Vec<PrivateBalance>,
    ) -> Strk20ShadowSweepStep {
        let invoke = PrivateInvoke::new(
            core,
            &self.acting.account_id,
            &self.origin,
            request,
            Vec::new(),
        );
        let Some(mut invoke) = invoke.map(PrivateInvoke::wallet_sweep) else {
            return self.fail(PREPARATION_FAILED);
        };
        let now = core.now().monotonic_ms;
        let step = invoke.advance(core, &self.origin, PrivacyReply::Start { now_ms: now });
        self.phase = Phase::Invoke {
            invoke: Box::new(invoke),
            held,
            balances,
        };
        self.on_invoke(core, step)
    }

    fn on_invoke(&mut self, core: &WalletCore, step: Option<InvokeStep>) -> Strk20ShadowSweepStep {
        match step {
            Some(InvokeStep::Proof(step)) => Strk20ShadowSweepStep::Prepare { step },
            Some(InvokeStep::Quote(request)) => Strk20ShadowSweepStep::RelayQuote { request },
            Some(InvokeStep::Review(fee)) => self.review(core, fee),
            Some(InvokeStep::Execute(request)) => Strk20ShadowSweepStep::RelayExecute { request },
            Some(InvokeStep::Submitted(hash)) => {
                self.phase = Phase::Closed;
                Strk20ShadowSweepStep::Submitted {
                    transaction_hash: felt::canonical(&hash),
                }
            }
            None => self.fail(PREPARATION_FAILED),
        }
    }

    /// The quoted fee against the private balance it comes from, then the nonce recorded, then
    /// the review.
    fn review(&mut self, core: &WalletCore, fee: Strk20InvokeFee) -> Strk20ShadowSweepStep {
        let Phase::Invoke { held, balances, .. } = &self.phase else {
            return self.fail(PREPARATION_FAILED);
        };
        let token = felt::parse(&fee.token);
        let balance = balances
            .iter()
            .find(|row| token.is_some() && felt::parse(&row.token_address) == token)
            .and_then(|row| U256::from_decimal(&row.balance));
        let affordable = U256::from_decimal(&fee.amount)
            .zip(balance)
            .is_some_and(|(amount, balance)| amount <= balance);
        if !affordable {
            return self.fail(INSUFFICIENT_PRIVATE_BALANCE);
        }
        let tokens = held.clone();
        if !self.recorded {
            let recorded = record_scope(
                core,
                &self.acting,
                self.pool,
                None,
                &self.origin,
                &self.label,
                Some(self.nonce),
            );
            if recorded.is_err() {
                return self.fail(PREPARATION_FAILED);
            }
            self.recorded = true;
        }
        Strk20ShadowSweepStep::Review {
            review: Strk20ShadowSweepReview {
                account_id: self.acting.account_id.clone(),
                origin: activity_origin(&self.origin),
                label: self.label.clone(),
                nonce: self.nonce.to_biguint().to_string(),
                anonymizer: address_text(&felt::canonical(&MAINNET_ANONYMIZER)),
                tokens,
                fee,
            },
        }
    }
}

#[cfg(test)]
#[path = "shadow_sweep_tests.rs"]
mod tests;
