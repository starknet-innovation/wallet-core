//! Removing a guardian or Braavos 2FA with the recovery phrase (audit A14b): mobile's export of
//! `wallet_core::send::recovery`. The plan is a `TransferPlan` over the one fixed self-call
//! `Invoke::recovery` builds; the host drives it as any send. Its confirmation reads
//! `TransferPlan::recovery_review`, and a refusal (`SendFailureCode::RecoveryRefused`, or
//! `SendError::RecoveryRefused` before a plan exists) is shown through
//! `recovery_refusal_message`.

use std::sync::Arc;

use wallet_core::allowances::retention::Ranking;
use wallet_core::send::escape::PendingChangeKind;
use wallet_core::send::plan::{Invoke, Kind};
use wallet_core::send::recovery::{Recovery, RecoveryRefusal};

use super::plan::TransferPlan;
use super::types::SendError;
use super::wallet_ext::Use;
use crate::wallet::WalletCore;

/// The step a recovery plan submits. The host picks a Ready account's from Home's verdict (a
/// ready escape: `GuardianComplete`, else `GuardianStart`); the plan refuses "The recovery step
/// changed" if the chain disagrees at review or submit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RecoveryStep {
    GuardianStart,
    GuardianComplete,
    TwoFactor,
}

/// The pending escape a start cancels, which Confirm acknowledges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ReplacedEscape {
    /// "A guardian-approved key change".
    OwnerEscape,
    /// "A guardian change".
    GuardianChange,
}

/// What a recovery's confirmation states. `max_fee` is the most the submission may spend, in fri
/// (decimal): show it, not the review's `fee`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RecoveryReview {
    pub step: RecoveryStep,
    /// When a Ready removal can be completed, or a 2FA removal takes effect (unix seconds).
    pub ready_at: u64,
    /// When a Ready removal's window closes; `None` for Braavos.
    pub expires_at: Option<u64>,
    pub replaces: Option<ReplacedEscape>,
    pub replaces_ready_at: Option<u64>,
    pub max_fee: String,
}

fn core_step(step: RecoveryStep) -> Recovery {
    match step {
        RecoveryStep::GuardianStart => Recovery::GuardianStart,
        RecoveryStep::GuardianComplete => Recovery::GuardianComplete,
        RecoveryStep::TwoFactor => Recovery::TwoFactor,
    }
}

fn step_of(step: Recovery) -> RecoveryStep {
    match step {
        Recovery::GuardianStart => RecoveryStep::GuardianStart,
        Recovery::GuardianComplete => RecoveryStep::GuardianComplete,
        Recovery::TwoFactor => RecoveryStep::TwoFactor,
    }
}

/// The extension's sentence for a recovery refusal's reason id (a `RecoveryRefused` failure's
/// `detail`, or `SendError::RecoveryRefused`'s `reason`); `None` for any other text.
#[uniffi::export]
pub fn recovery_refusal_message(reason: String) -> Option<String> {
    RecoveryRefusal::from_id(&reason).map(|refusal| refusal.to_string())
}

#[uniffi::export]
impl WalletCore {
    /// A plan that submits `step` for the vault account `account_id`: a Ready account's guardian
    /// escape, or a Braavos account's 2FA removal. Requires an unlocked wallet. Refuses an
    /// account of the other family here; the plan refuses a Ledger account before any read.
    pub fn prepare_recovery(
        self: Arc<Self>,
        account_id: String,
        step: RecoveryStep,
    ) -> Result<Arc<TransferPlan>, SendError> {
        let acting = self.plan_account_for(&account_id, Use::Sign)?;
        let invoke = Invoke::recovery(&acting.account, core_step(step)).map_err(|refusal| {
            SendError::RecoveryRefused {
                reason: refusal.id().into(),
            }
        })?;
        Ok(TransferPlan::new(
            &self,
            acting,
            Kind::Invoke(Box::new(invoke)),
            Ranking::default(),
        ))
    }
}

#[uniffi::export]
impl TransferPlan {
    /// What the last review of a recovery stated; `None` for any other plan or before it.
    pub fn recovery_review(&self) -> Option<RecoveryReview> {
        let plan = self.lock_plan();
        let review = plan.recovery_review()?;
        Some(RecoveryReview {
            step: step_of(review.step),
            ready_at: review.ready_at,
            expires_at: review.expires_at,
            replaces: review.replaces.map(|change| match change.kind {
                PendingChangeKind::OwnerEscape => ReplacedEscape::OwnerEscape,
                PendingChangeKind::GuardianChange => ReplacedEscape::GuardianChange,
            }),
            replaces_ready_at: review.replaces.map(|change| change.ready_at),
            max_fee: review.max_fee.to_decimal(),
        })
    }
}
