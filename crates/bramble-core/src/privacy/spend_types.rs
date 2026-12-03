//! Mobile contract for a reviewed private spend.

use super::proof_steps::{Strk20ProofError, Strk20ProofStep};
use super::types::{PrivacyError, PrivacyStep};
use crate::send::types::SendAmountError;

#[derive(Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Strk20SpendKind {
    PrivateSend,
    Unshield,
}

#[derive(uniffi::Record)]
pub struct Strk20SpendReview {
    pub account_id: String,
    pub kind: Strk20SpendKind,
    pub recipient: String,
    pub token_address: String,
    pub token_symbol: String,
    pub amount: String,
    pub fee_recipient: String,
    pub fee_token_address: String,
    pub fee_symbol: String,
    pub fee_amount: String,
    pub withdrawal_is_public: bool,
    pub fee_reveals_sent_asset: bool,
    pub expires_at_ms: u64,
}

#[derive(uniffi::Enum)]
pub enum Strk20SpendStep {
    /// Driven to completion by the spend session. The discovery body may carry a viewing key.
    BalanceRead {
        step: PrivacyStep,
        deadline_ms: u64,
    },
    Proof {
        step: Strk20ProofStep,
    },
    /// GET the pinned independent price URL. Reply using the given transport id.
    Price {
        id: u64,
        url: String,
        deadline_ms: u64,
        max_response_bytes: u64,
    },
    /// POST JSON once to this URL, with redirects, retries, caching and logging disabled.
    RelayQuote {
        id: u64,
        url: String,
        body: Vec<u8>,
        deadline_ms: u64,
        max_response_bytes: u64,
    },
    /// Present this exact action and fee. The session accepts confirmation only once.
    Review {
        review: Strk20SpendReview,
    },
    /// A durable claim already exists. POST JSON at most once, with redirects, retries, caching
    /// and logging disabled. Cancellation, timeout and an unreadable reply are unknown outcomes.
    RelayExecute {
        id: u64,
        url: String,
        body: Vec<u8>,
        deadline_ms: u64,
        max_response_bytes: u64,
    },
    /// The relay's reported transaction hash, available for receipt observation.
    Submitted {
        transaction_hash: String,
    },
    /// The journal remains active and a later proof must first resolve it from the pool.
    OutcomeUnknown,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum Strk20SpendError {
    #[error(transparent)]
    Proof { error: Strk20ProofError },
    #[error("Enter a valid Starknet address")]
    InvalidRecipient,
    #[error("This recipient resembles a trusted address")]
    PoisonedRecipient,
    #[error("Unknown private balance token")]
    UnknownToken,
    #[error("Invalid private spend amount")]
    InvalidAmount { reason: SendAmountError },
    #[error("Private spend amount is outside the supported range")]
    AmountOutsideRange,
    #[error("Deploy the account before spending private balances")]
    AccountUndeployed,
    #[error("Private balances are unavailable for this account")]
    SenderUnregistered,
    #[error("The recipient has not activated private balances")]
    RecipientUnregistered,
    /// The extension's `privacyShortfall(symbol, "private")`, naming the token that is short
    /// (the relay fee's when it is paid in another token).
    #[error("Not enough private {token_symbol}")]
    InsufficientFunds { token_symbol: String },
    #[error("The private relay quote could not be verified")]
    InvalidQuote,
    #[error("Private spend terms expired or changed. Review the payment again.")]
    ReviewChanged,
    #[error("The private proof expired before submission. Review the payment again.")]
    ProofExpired,
}

impl From<Strk20ProofError> for Strk20SpendError {
    fn from(error: Strk20ProofError) -> Self {
        Self::Proof { error }
    }
}

impl From<PrivacyError> for Strk20SpendError {
    fn from(error: PrivacyError) -> Self {
        Strk20ProofError::from(error).into()
    }
}
