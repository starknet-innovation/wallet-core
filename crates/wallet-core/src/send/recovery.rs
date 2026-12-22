//! Removing a second factor with the recovery phrase (audit A14b): the extension's
//! `argent-recovery.ts` (a Ready account's guardian escape, started then completed) and
//! `braavos-recovery.ts` (a Braavos account's deferred 2FA removal), over `recovery-shared.ts`.
//!
//! Each is exactly one fixed self-call, the one carve-out each account contract makes for its
//! owner key alone. `invoke::check` refuses every call to the account itself, and the probe
//! refuses a guardian and an active 2FA signer; only a batch built here by [`Invoke::recovery`]
//! is let past both, and the plan holds it to the call that constructor builds
//! (`Recovery::matches`). No host and no dapp batch can name one.

use super::call_decode::CallKind;
use super::calls::{execute_calldata, Call};
use super::escape::{EscapeError, PendingChange, PendingChangeKind};
use super::invoke::{Invoke, ReviewedCall};
use super::types::Account;
use super::u256::U256;
use crate::Felt;

/// `trigger_escape_guardian`, `escape_guardian` and Braavos's `deferred_remove_signers`.
const TRIGGER_ESCAPE_GUARDIAN: &str = "trigger_escape_guardian";
const ESCAPE_GUARDIAN: &str = "escape_guardian";
const DEFERRED_REMOVE_SIGNERS: &str = "deferred_remove_signers";

/// `MAX_ESCAPE_FEE_FRI`: a Ready account refuses an escape whose fee exceeds 5 STRK.
pub const MAX_ESCAPE_FEE_FRI: u128 = 5_000_000_000_000_000_000;
/// `MAX_RECOVERY_FEE_FRI`: a Braavos account refuses a removal whose fee exceeds 100 STRK.
pub const MAX_BRAAVOS_RECOVERY_FEE_FRI: u128 = 100_000_000_000_000_000_000;

/// The step a recovery plan submits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovery {
    /// Ready: `trigger_escape_guardian(None)`, which starts the security period.
    GuardianStart,
    /// Ready: `escape_guardian()`, once the escape is ready and before it expires.
    GuardianComplete,
    /// Braavos: `deferred_remove_signers()`, which takes effect after the account's delay.
    TwoFactor,
}

impl Recovery {
    /// The activity row's text, the extension's.
    pub fn summary(self) -> &'static str {
        match self {
            Self::GuardianStart => "Start guardian removal",
            Self::GuardianComplete => "Complete guardian removal",
            Self::TwoFactor => "Start 2FA removal",
        }
    }

    pub(crate) fn is_guardian(self) -> bool {
        !matches!(self, Self::TwoFactor)
    }

    /// The account's own on-chain fee cap for this call, in fri.
    pub(crate) fn cap(self) -> U256 {
        U256::from_u128(if self.is_guardian() {
            MAX_ESCAPE_FEE_FRI
        } else {
            MAX_BRAAVOS_RECOVERY_FEE_FRI
        })
    }

    /// The one call this step is, to `account` itself. `Option<Signer>::None` is the felt 1.
    fn call(self, account: &Felt) -> Call {
        let (entrypoint, calldata) = match self {
            Self::GuardianStart => (TRIGGER_ESCAPE_GUARDIAN, vec![Felt::ONE]),
            Self::GuardianComplete => (ESCAPE_GUARDIAN, Vec::new()),
            Self::TwoFactor => (DEFERRED_REMOVE_SIGNERS, Vec::new()),
        };
        Call {
            contract_address: *account,
            entrypoint: entrypoint.into(),
            calldata,
        }
    }

    /// Whether `invoke` is exactly this step's call from `account`, as [`Invoke::recovery`]
    /// built it: the plan's check before it reads anything.
    pub(crate) fn matches(self, account: &Felt, invoke: &Invoke) -> bool {
        let calls = [self.call(account)];
        invoke.calls == calls
            && invoke.calldata == execute_calldata(&calls)
            && invoke.proof.is_none()
            && invoke.allowances.is_empty()
    }
}

/// Why a recovery was refused. `id` is the closed reason a `SendFailureCode::RecoveryRefused`
/// carries in `detail`; `Display` is the extension's sentence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecoveryRefusal {
    #[error("Account recovery is only available for Ready accounts")]
    NotReady,
    #[error("Account recovery is only available for Braavos accounts")]
    NotBraavos,
    #[error("Account recovery is not available for Ledger accounts")]
    Ledger,
    #[error("This account has no guardian to remove")]
    NoGuardian,
    #[error("This account has no 2FA signer to remove")]
    NoTwoFactor,
    #[error("A 2FA removal is already pending for this account")]
    TwoFactorPending,
    #[error("This account has a backup guardian, so the guardian cannot be removed with the recovery phrase")]
    BackupPresent,
    #[error("Could not check this account's backup guardian")]
    BackupUnchecked,
    #[error("This account allows one escape attempt every 12 hours")]
    EscapeTooRecent,
    #[error("Could not check this account's escape limit")]
    EscapeLimitUnchecked,
    #[error("Guardian removal is still in its waiting period")]
    WaitingPeriod,
    #[error("The recovery step changed. Review it and try again.")]
    StepChanged,
    #[error("A guardian-approved key change is pending. Review it and try again.")]
    OwnerEscapePending,
    #[error("A guardian change is pending. Review it and try again.")]
    GuardianChangePending,
    #[error("The recovery fee changed. Review it and try again.")]
    FeeChanged,
    #[error("The recovery fee could not be read in STRK.")]
    FeeUnreadable,
    #[error("Recovery fee exceeds the account's on-chain cap")]
    FeeOverCap,
    #[error("Deployed Argent account owner does not match the wallet signer")]
    ArgentOwnerChanged,
    #[error("Deployed Argent account owner type is not supported by this wallet")]
    ArgentOwnerType,
    #[error("Deployed Argent account class is not one this wallet can recover")]
    ArgentRelease,
    #[error("Deployed Braavos account owner does not match the wallet signer")]
    BraavosOwnerChanged,
    #[error("Deployed Braavos account class is not a release this wallet recognizes")]
    BraavosRelease,
    #[error("This account's signer setup cannot be recovered with the recovery phrase")]
    Unrecoverable,
    #[error("{0}")]
    Escape(EscapeError),
}

const IDS: [(RecoveryRefusal, &str); 26] = [
    (RecoveryRefusal::NotReady, "not-ready"),
    (RecoveryRefusal::NotBraavos, "not-braavos"),
    (RecoveryRefusal::Ledger, "ledger"),
    (RecoveryRefusal::NoGuardian, "no-guardian"),
    (RecoveryRefusal::NoTwoFactor, "no-two-factor"),
    (RecoveryRefusal::TwoFactorPending, "two-factor-pending"),
    (RecoveryRefusal::BackupPresent, "backup-present"),
    (RecoveryRefusal::BackupUnchecked, "backup-unchecked"),
    (RecoveryRefusal::EscapeTooRecent, "escape-too-recent"),
    (
        RecoveryRefusal::EscapeLimitUnchecked,
        "escape-limit-unchecked",
    ),
    (RecoveryRefusal::WaitingPeriod, "waiting-period"),
    (RecoveryRefusal::StepChanged, "step-changed"),
    (RecoveryRefusal::OwnerEscapePending, "owner-escape-pending"),
    (
        RecoveryRefusal::GuardianChangePending,
        "guardian-change-pending",
    ),
    (RecoveryRefusal::FeeChanged, "fee-changed"),
    (RecoveryRefusal::FeeUnreadable, "fee-unreadable"),
    (RecoveryRefusal::FeeOverCap, "fee-over-cap"),
    (RecoveryRefusal::ArgentOwnerChanged, "argent-owner-changed"),
    (RecoveryRefusal::ArgentOwnerType, "argent-owner-type"),
    (RecoveryRefusal::ArgentRelease, "argent-release"),
    (
        RecoveryRefusal::BraavosOwnerChanged,
        "braavos-owner-changed",
    ),
    (RecoveryRefusal::BraavosRelease, "braavos-release"),
    (RecoveryRefusal::Unrecoverable, "unrecoverable"),
    (
        RecoveryRefusal::Escape(EscapeError::Status),
        "escape-status",
    ),
    (RecoveryRefusal::Escape(EscapeError::Type), "escape-type"),
    (RecoveryRefusal::Escape(EscapeError::Escape), "escape"),
];

impl RecoveryRefusal {
    /// The closed reason id a failure's `detail` carries.
    pub fn id(self) -> &'static str {
        IDS.iter()
            .find(|(refusal, _)| *refusal == self)
            .map_or("unrecoverable", |(_, id)| id)
    }

    /// The refusal a failure's `detail` names; `None` for any other text.
    pub fn from_id(id: &str) -> Option<Self> {
        IDS.iter()
            .find(|(_, known)| *known == id)
            .map(|(refusal, _)| *refusal)
    }

    /// The refusal a pending escape that the review did not show raises.
    pub(crate) fn pending(kind: PendingChangeKind) -> Self {
        match kind {
            PendingChangeKind::OwnerEscape => Self::OwnerEscapePending,
            PendingChangeKind::GuardianChange => Self::GuardianChangePending,
        }
    }
}

/// What a recovery's confirmation states (`ArgentRecoveryReview` and the Braavos review's
/// reply): the step; when the removal can be completed (Ready) or takes effect (Braavos), from
/// the latest block for anything started now; when a Ready removal's window closes (`None` for
/// Braavos); the pending escape a start cancels, which Confirm acknowledges; and the maximum fee,
/// `min(floor(spend × 3/2), cap)`, the ceiling submit is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryReview {
    pub step: Recovery,
    pub ready_at: u64,
    pub expires_at: Option<u64>,
    pub replaces: Option<PendingChange>,
    pub max_fee: U256,
}

impl Invoke {
    /// The one batch a recovery submits: `step`'s fixed self-call from `account`, reviewed as the
    /// extension's activity row names it. Refuses an account of the other family, as the
    /// extension's flows do first; the plan refuses a Ledger account before any read. The only
    /// constructor of a batch the plan lets call its own account.
    pub fn recovery(account: &Account, step: Recovery) -> Result<Self, RecoveryRefusal> {
        match step {
            Recovery::GuardianStart | Recovery::GuardianComplete if !account.is_argent() => {
                return Err(RecoveryRefusal::NotReady)
            }
            Recovery::TwoFactor if !account.is_braavos() => {
                return Err(RecoveryRefusal::NotBraavos)
            }
            _ => {}
        }
        let calls = vec![step.call(&account.address)];
        let summary = step.summary().to_string();
        Ok(Self {
            network: account.network,
            sender: account.address,
            calldata: execute_calldata(&calls),
            calls,
            reviewed: vec![ReviewedCall {
                kind: CallKind::Unknown,
                summary: summary.clone(),
                flags: Vec::new(),
            }],
            summary,
            activity_summary: None,
            activity_asset: None,
            activity_counterparty: None,
            dapp_origin: None,
            allowances: Vec::new(),
            fee_balance: None,
            proof: None,
            recovery: Some(step),
        })
    }

    /// The recovery step this batch is, when [`Invoke::recovery`] built it.
    pub fn recovery_step(&self) -> Option<Recovery> {
        self.recovery
    }
}

#[cfg(test)]
#[path = "recovery_tests.rs"]
mod tests;
