//! The confirmation gate for a reviewed shield. The wrapped send plan is only driven here.

use std::sync::{Arc, Mutex, Weak};

use wallet_core::privacy::config::Route;
use wallet_core::send::fees::FeeUnit;
use wallet_core::send::types::FeeAffordability;
use wallet_core::send::u256::U256;

use super::proof_steps::{Strk20ProofError as Refusal, Strk20ProofPurpose};
use super::shield::{CheckedShield, Shield, ShieldChecks};
use super::types::PrivacyError;
use crate::send::wallet_ext::PlanAccount;
use crate::wallet::guard;
use crate::{felt, SendFailure, SendStep, StepReply, TransferPlan, TransferReview, WalletCore};

const READ_TIMEOUT_MS: u64 = 30_000;

#[derive(uniffi::Enum)]
pub enum Strk20ShieldStep {
    Send {
        step: SendStep,
    },
    /// Read from the same chain-checked RPC used by the proof and send stages.
    Check {
        id: u64,
        body: String,
        purpose: Strk20ProofPurpose,
        deadline_ms: u64,
        max_response_bytes: u64,
    },
}

#[derive(uniffi::Record)]
pub struct Strk20ShieldReview {
    pub amount: String,
    pub token_symbol: String,
    pub recipient: String,
    pub to_self: bool,
    /// This batch publicly links the account and its viewing public key.
    pub activates: bool,
    /// The pool fee, in STRK base units.
    pub pool_fee_fri: String,
    pub transaction: TransferReview,
}

enum Stage {
    Sending {
        review_ready: bool,
    },
    Checking {
        checks: Box<ShieldChecks>,
        deadline: u64,
        fee: U256,
    },
    Closed,
}

#[derive(uniffi::Object)]
pub struct Strk20ShieldPlan {
    core: Weak<WalletCore>,
    acting: PlanAccount,
    route: Route,
    shield: Arc<Shield>,
    checked: CheckedShield,
    plan: Arc<TransferPlan>,
    stage: Mutex<Stage>,
}

impl Strk20ShieldPlan {
    pub(super) fn new(
        core: &Arc<WalletCore>,
        acting: &PlanAccount,
        route: &Route,
        shield: Arc<Shield>,
        checked: CheckedShield,
        plan: Arc<TransferPlan>,
    ) -> Arc<Self> {
        Arc::new(Self {
            core: Arc::downgrade(core),
            acting: acting.clone(),
            route: route.clone(),
            shield,
            checked,
            plan,
            stage: Mutex::new(Stage::Sending {
                review_ready: false,
            }),
        })
    }

    fn advance_current(
        &self,
        stage: &mut Stage,
        reply: StepReply,
    ) -> Result<Strk20ShieldStep, Refusal> {
        let Some(core) = self.core.upgrade() else {
            return Err(PrivacyError::PlanClosed.into());
        };
        if core.session_generation() != Some(self.acting.generation) {
            return Err(PrivacyError::Locked.into());
        }
        match std::mem::replace(stage, Stage::Closed) {
            Stage::Sending { review_ready: true } if matches!(reply, StepReply::Confirm) => {
                let fee = self
                    .plan
                    .current_review()
                    .as_ref()
                    .and_then(confirmable_fee)
                    .ok_or(PrivacyError::OutOfOrder)?;
                self.shield.check_recipient(&core, &self.acting)?;
                let checks = Box::new(ShieldChecks::new(&self.shield, Some(self.checked), 1 << 31));
                self.next_check(stage, &core, checks, fee)
            }
            Stage::Sending { .. } => self.advance_send(stage, reply),
            Stage::Checking {
                mut checks,
                deadline,
                fee,
            } => {
                match reply {
                    StepReply::Rpc { id, body, .. } if core.now().monotonic_ms < deadline => {
                        checks.accept(&self.shield, id, &body)?
                    }
                    StepReply::Rpc { .. } | StepReply::TransportFailure { .. } => {
                        return Err(Refusal::ServiceUnavailable)
                    }
                    _ => return Err(PrivacyError::OutOfOrder.into()),
                }
                self.next_check(stage, &core, checks, fee)
            }
            Stage::Closed => Err(PrivacyError::PlanClosed.into()),
        }
    }

    fn next_check(
        &self,
        stage: &mut Stage,
        core: &WalletCore,
        checks: Box<ShieldChecks>,
        fee: U256,
    ) -> Result<Strk20ShieldStep, Refusal> {
        if let Some(request) = checks.request(&self.shield, &self.acting, &self.route)? {
            let deadline_ms = core.now().monotonic_ms.saturating_add(READ_TIMEOUT_MS);
            *stage = Stage::Checking {
                checks,
                deadline: deadline_ms,
                fee,
            };
            return Ok(Strk20ShieldStep::Check {
                id: request.id,
                body: request.body,
                purpose: request.purpose,
                deadline_ms,
                max_response_bytes: wallet_core::rpc::MAX_RESPONSE_BYTES as u64,
            });
        }
        if checks.finish().remaining_strk < fee {
            return Err(Refusal::InsufficientShieldBalance);
        }
        self.shield.check_recipient(core, &self.acting)?;
        self.advance_send(stage, StepReply::Confirm)
    }

    fn advance_send(
        &self,
        stage: &mut Stage,
        reply: StepReply,
    ) -> Result<Strk20ShieldStep, Refusal> {
        let step = self
            .plan
            .advance(reply)
            .map_err(|error| Refusal::Send { error })?;
        *stage = match &step {
            SendStep::Failed { .. } => Stage::Closed,
            step => Stage::Sending {
                review_ready: matches!(step, SendStep::Review),
            },
        };
        Ok(Strk20ShieldStep::Send { step })
    }
}

#[uniffi::export]
impl Strk20ShieldPlan {
    /// Start with `Start`, relay send and check steps, then confirm the shield review.
    pub fn advance(&self, reply: StepReply) -> Result<Strk20ShieldStep, Refusal> {
        let mut stage = self.stage.lock().unwrap_or_else(|poisoned| {
            let mut stage = poisoned.into_inner();
            *stage = Stage::Closed;
            stage
        });
        self.advance_current(&mut stage, reply).inspect_err(|_| {
            *stage = Stage::Closed;
            self.plan.close();
        })
    }

    pub fn current_review(&self) -> Option<Strk20ShieldReview> {
        let stage = self.stage.lock().ok()?;
        let mut transaction = self.plan.current_review()?;
        transaction.can_confirm = matches!(*stage, Stage::Sending { review_ready: true })
            && confirmable_fee(&transaction).is_some();
        Some(Strk20ShieldReview {
            amount: self.shield.amount_display(),
            token_symbol: self.shield.token.symbol.clone(),
            recipient: wallet_core::js::felt::address_text(&felt::canonical(
                &self.shield.recipient,
            )),
            to_self: self.shield.to_self,
            activates: self.checked.activate,
            pool_fee_fri: self.checked.fee.to_string(),
            transaction,
        })
    }

    pub fn interrupted_failure(&self) -> Option<SendFailure> {
        self.plan.interrupted_failure()
    }

    pub fn cancel(&self) {
        *guard(&self.stage) = Stage::Closed;
        self.plan.close();
    }
}

/// The confirmation button and the Confirm transition read the same reviewed fee.
fn confirmable_fee(review: &TransferReview) -> Option<U256> {
    if !review.can_confirm
        || review.requires_deployment
        || review.affordability != FeeAffordability::Sufficient
    {
        return None;
    }
    let fee = review.fee.as_ref().filter(|fee| fee.unit == FeeUnit::Fri)?;
    U256::from_decimal(&fee.max_spend)
}
