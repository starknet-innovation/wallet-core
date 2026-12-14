//! The mobile transport and progress vocabulary for a STRK20 proof preparation.

use std::sync::Arc;

use wallet_core::privacy::job::ProofPurpose;
use wallet_core::privacy::prepare::{Phase, PrepareRefusal, Progress};
use wallet_core::privacy::proof::ProofRefusal;
use wallet_core::send::maturity::MaturityRefusal;

use crate::TransferPlan;

/// The extension's `STRK20_PHASES` labels mobile reports: a preparation's, then the relay post.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Strk20Phase {
    WaitingForPoolMaturity,
    BuildingProofRequest,
    Proving,
    /// A private send or unshield after its proof, until the relay answers.
    RelayingPrivately,
}

impl From<Phase> for Strk20Phase {
    fn from(phase: Phase) -> Self {
        match phase {
            Phase::WaitingForPoolMaturity => Self::WaitingForPoolMaturity,
            Phase::BuildingProofRequest => Self::BuildingProofRequest,
            Phase::Proving => Self::Proving,
        }
    }
}

#[derive(uniffi::Record)]
pub struct Strk20Progress {
    pub phase: Strk20Phase,
    pub attempt: u32,
    pub attempts: u32,
}

impl From<Progress> for Strk20Progress {
    fn from(progress: Progress) -> Self {
        Self {
            phase: progress.phase.into(),
            attempt: progress.attempt,
            attempts: progress.attempts,
        }
    }
}

#[derive(uniffi::Enum)]
pub enum Strk20ProofPurpose {
    ChainId,
    Registration,
    PoolFee,
    ShieldDeployment,
    ShieldBalance,
    OutgoingState,
    IncomingState,
    PoolNonce,
    BlockNumber,
    ProofValidity,
    Prove,
    SponsorQuote,
    Maturity,
    Readiness,
}

impl From<ProofPurpose> for Strk20ProofPurpose {
    fn from(purpose: ProofPurpose) -> Self {
        match purpose {
            ProofPurpose::OutgoingState => Self::OutgoingState,
            ProofPurpose::IncomingState => Self::IncomingState,
            ProofPurpose::PoolNonce => Self::PoolNonce,
            ProofPurpose::BlockNumber => Self::BlockNumber,
            ProofPurpose::ProofValidity => Self::ProofValidity,
            ProofPurpose::Prove => Self::Prove,
            ProofPurpose::Maturity => Self::Maturity,
            ProofPurpose::Readiness => Self::Readiness,
        }
    }
}

/// The next step. Request deadlines are absolute on the wallet host's monotonic clock.
// A uniffi::Enum: uniffi 0.31 has no Box<T> converter, and `Held` must carry the whole card since its change line is a signing fact.
#[allow(clippy::large_enum_variant)]
#[derive(uniffi::Enum)]
pub enum Strk20ProofStep {
    /// Relay the opaque body as JSON to this URL only, with redirects and caching disabled.
    /// The body can contain the viewing key. Do not inspect, log, or persist it.
    Post {
        id: u64,
        url: String,
        body: Vec<u8>,
        purpose: Strk20ProofPurpose,
        deadline_ms: u64,
        max_response_bytes: u64,
    },
    /// Relay the public JSON-RPC body to the same selected node for this session.
    Rpc {
        id: u64,
        body: String,
        purpose: Strk20ProofPurpose,
        deadline_ms: u64,
        max_response_bytes: u64,
    },
    Wait {
        delay_ms: u64,
    },
    /// Terminal. The redacted CallSet is durable and can be reviewed and co-signed.
    Held {
        review: super::callsets::Strk20CallSetReview,
    },
    /// Terminal. A judged proof and the next stage are durable under this CallSet id.
    CallSetProved {
        id: String,
        proving_block: u64,
    },
    /// Terminal. Run the standard send plan from `Start` and show its review before `Confirm`.
    /// `pool_fee_fri` is the registration fee the plan approves, read at `Fee` (0: no approval).
    Review {
        plan: Arc<TransferPlan>,
        pool_fee_fri: String,
    },
    /// Terminal. Show the frozen sponsor authorization before confirming.
    SponsoredShieldReview {
        plan: Arc<super::sponsored_shield::Strk20SponsoredShieldPlan>,
    },
    /// Terminal. Drive the reviewed shield through its confirmation checks and send plan.
    ShieldReview {
        plan: Arc<super::shield_plan::Strk20ShieldPlan>,
    },
}

/// A maturity refusal retains the reason the app needs for retry or recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum Strk20MaturityError {
    #[error("strk20 services unavailable")]
    ServiceUnavailable,
    #[error("An earlier private transaction is still unresolved")]
    Unresolved,
    #[error("An earlier private transaction may still go through")]
    Stranded,
    #[error("Waiting for pool maturity did not finish within {seconds} s")]
    WaitExceeded { seconds: u64 },
}

impl From<MaturityRefusal> for Strk20MaturityError {
    fn from(refusal: MaturityRefusal) -> Self {
        match refusal {
            MaturityRefusal::ServiceUnavailable => Self::ServiceUnavailable,
            MaturityRefusal::Unresolved => Self::Unresolved,
            MaturityRefusal::Stranded => Self::Stranded,
            MaturityRefusal::WaitExceeded(seconds) => Self::WaitExceeded { seconds },
        }
    }
}

/// Fixed failures. Service text and proof internals stay out of the bindings.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum Strk20ProofError {
    #[error(transparent)]
    Privacy { error: super::types::PrivacyError },
    #[error(transparent)]
    Maturity { error: Strk20MaturityError },
    #[error("STRK20 proof preparation exceeded its time budget")]
    WaitExceeded { phase: Strk20Phase, budget_ms: u64 },
    #[error("The RPC reported a different network")]
    WrongChain,
    #[error("Private balances are already active for this account")]
    AlreadyRegistered,
    #[error("STRK20 services unavailable")]
    ServiceUnavailable,
    #[error("STRK20 services are rate limited")]
    RateLimited,
    #[error("The proof preparation would link private activity")]
    PrivacyLeak,
    #[error("Enter a valid Starknet address")]
    InvalidShieldRecipient,
    #[error("Unknown shield token")]
    UnknownShieldToken,
    #[error("Invalid shield amount")]
    InvalidShieldAmount {
        reason: crate::send::types::SendAmountError,
    },
    #[error("Amount is outside the Starknet field range")]
    ShieldAmountOutsideField,
    #[error("This recipient resembles a trusted address")]
    PoisonedShieldRecipient,
    #[error("Deploy the account before shielding")]
    ShieldAccountUndeployed,
    #[error("Activate private balances before shielding to another account")]
    ShieldSenderUnregistered,
    #[error("The recipient has not activated private balances")]
    ShieldRecipientUnregistered,
    /// The pool holds another wallet's viewing key for the account (the extension's
    /// `other-wallet`, `PRIVACY_OTHER_WALLET_ACTION`): raised before any proof, signature or fee,
    /// for every private action. Final.
    #[error(
        "Another wallet set up privacy for this account. Use that wallet to shield or unshield."
    )]
    OtherWallet,
    /// The pool's key for the account, or this wallet's own, could not be read
    /// (`PRIVACY_REGISTRATION_UNCHECKED`). Retryable; nothing was signed.
    #[error("Couldn't check this account's privacy setup. Try again.")]
    RegistrationUnchecked,
    #[error("The public balance cannot cover the shield and its fees")]
    InsufficientShieldBalance,
    #[error("Private balances or pool fees changed. Review the shield again.")]
    ShieldChanged,
    #[error(transparent)]
    Send { error: crate::SendError },
    #[error("The sponsored shield authorization or proof expired. Review the shield again.")]
    SponsoredShieldExpired,
    #[error(
        "The held STRK20 request expired or the pool changed. Prepare and approve a fresh request."
    )]
    HeldProofExpired,
    #[error("STRK20 proof preparation was refused")]
    Refused,
}

impl From<super::types::PrivacyError> for Strk20ProofError {
    fn from(error: super::types::PrivacyError) -> Self {
        Self::Privacy { error }
    }
}

impl From<MaturityRefusal> for Strk20ProofError {
    fn from(refusal: MaturityRefusal) -> Self {
        Self::Maturity {
            error: refusal.into(),
        }
    }
}

impl From<PrepareRefusal> for Strk20ProofError {
    fn from(refusal: PrepareRefusal) -> Self {
        use wallet_core::privacy::types::PrivacyFailure;
        match refusal {
            PrepareRefusal::Maturity(refusal) => refusal.into(),
            PrepareRefusal::WaitExceeded { phase, budget_ms } => Self::WaitExceeded {
                phase: phase.into(),
                budget_ms,
            },
            PrepareRefusal::Proof(ProofRefusal::Locked) => {
                super::types::PrivacyError::Locked.into()
            }
            PrepareRefusal::Proof(ProofRefusal::PrivacyLeak) => Self::PrivacyLeak,
            PrepareRefusal::Proof(
                ProofRefusal::Throttled | ProofRefusal::Discovery(PrivacyFailure::RateLimited),
            ) => Self::RateLimited,
            PrepareRefusal::Proof(
                ProofRefusal::ProverUnavailable
                | ProofRefusal::NonceUnavailable
                | ProofRefusal::Discovery(PrivacyFailure::ServiceUnavailable),
            ) => Self::ServiceUnavailable,
            _ => Self::Refused,
        }
    }
}
