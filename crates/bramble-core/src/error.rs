//! `CoreError`, every failure the core reports across the FFI boundary.

/// Every failure the core reports across the FFI boundary.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CoreError {
    #[error("invalid input: {reason}")]
    InvalidInput { reason: String },
    #[error("key management failure during {operation}")]
    Kms { operation: String },
    #[error("wrong password")]
    WrongPassword,
    #[error("storage failure: {reason}")]
    Storage { reason: String },
    /// Biometric unlock is not set up (no slot, or the vault predates it).
    #[error("biometric unlock is not enabled")]
    BiometricUnavailable,
    /// The biometric slot no longer opens.
    #[error("biometric unlock was invalidated")]
    BiometricInvalidated,
    /// A node reply the core will not interpret.
    #[error("rpc failure: {reason}")]
    Rpc { reason: String },
    // Mobile's variants, after the extension's so its bindings keep their order.
    #[error("wallet is locked")]
    Locked,
    #[error("no wallet on this device")]
    NoWallet,
    #[error("a wallet already exists on this device")]
    WalletExists,
    /// Too many wrong passphrases: no attempt is allowed for `retry_after_ms`.
    #[error("too many attempts; retry in {retry_after_ms} ms")]
    Throttled { retry_after_ms: u64 },
    /// Nostr coordination failed; `reason` is a fixed operation name, never input text.
    #[error("coordination failure: {reason}")]
    Coordination { reason: String },
    /// The journal holds an earlier private (STRK20) write from this account or multisig that is
    /// unresolved, or accepted at or after the proof's block. The host may offer "Unlock anyway"
    /// (`unlock_*_strk20_pending_write`) once the person reads that it may still land. `reason`
    /// is fixed text.
    #[error("{reason}")]
    Strk20PriorWriteUnresolved { reason: String },
    /// A private (STRK20) write in this scope is being prepared or sent right now, in this
    /// process. Unlock refuses it too: wait for that write to finish. `reason` is fixed text.
    #[error("{reason}")]
    Strk20PriorWriteInFlight { reason: String },
    /// Removing a multisig waits for the person to confirm: this wallet holds its viewing key, or
    /// the record holds an undeployed account's only deployment commitment, or terminal history.
    /// `reason` names the key and what else goes. Ask, then call
    /// `remove_multisig` again with `confirm_history_removal`. `reason` is fixed text.
    #[error("{reason}")]
    MultisigRemovalUnconfirmed { reason: String },
}

impl From<starknet_wallet_core::Error> for CoreError {
    fn from(error: starknet_wallet_core::Error) -> Self {
        match error {
            starknet_wallet_core::Error::InvalidInput { reason } => Self::InvalidInput { reason },
            starknet_wallet_core::Error::Kms { operation } => Self::Kms { operation },
            starknet_wallet_core::Error::WrongPassword => Self::WrongPassword,
            starknet_wallet_core::Error::Storage { reason } => Self::Storage { reason },
            starknet_wallet_core::Error::BiometricUnavailable => Self::BiometricUnavailable,
            starknet_wallet_core::Error::BiometricInvalidated => Self::BiometricInvalidated,
            starknet_wallet_core::Error::Rpc { reason } => Self::Rpc { reason },
        }
    }
}
