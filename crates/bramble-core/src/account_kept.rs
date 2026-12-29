//! The accounts a vault holds that mobile keeps unused (`vault_wire::Kept`), listed so the host
//! can show them as not usable on this device rather than as missing. Public data only: no key,
//! and nothing here makes a kept record selectable or able to sign.

use crate::account_names::address_label;
use crate::vault_rules::{is_ledger, seed_id};
use crate::vault_wire::{Account, Kept};
use crate::wallet::WalletCore;
use crate::{CoreError, NetworkId};

/// Why mobile does not operate an account the vault holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UnusableReason {
    /// A Ledger account mobile does not operate: its record is not what its stored key places.
    Ledger,
    /// Derived from a phrase imported beside the wallet's own.
    ImportedPhrase,
    /// On a network mobile does not have (the extension's devnet).
    OtherNetwork,
    /// A record mobile cannot re-derive from a key it holds (a raw-key import at a pasted
    /// address, a class or index mobile does not derive, a key that does not match), or one past
    /// the number of accounts mobile operates. A phrase account found by address is operated
    /// (`vault_admit`, A15c).
    NotDerivedHere,
    /// Protected by a post-quantum signer mobile does not sign (Falcon-512, or a key the phrase
    /// does not derive), or turning protection on (vault schema 15, issue 1140): its account
    /// refuses a Stark-only signature.
    QuantumProtected,
}

/// One account kept unused.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UnusableAccount {
    pub id: String,
    /// The vault's network id (`SN_MAIN`, `SN_SEPOLIA`, `SN_DEVNET`, ...).
    pub network_id: String,
    pub address: String,
    /// `accountLabel(address)`, 6…4.
    pub short_address: String,
    pub reason: UnusableReason,
}

fn reason(account: &Account, kept: &Kept) -> UnusableReason {
    // A Ledger record has no seed id, so only its place relative to the network check moved.
    if kept.quantum_protected(&account.id) {
        UnusableReason::QuantumProtected
    } else if seed_id(account).is_some() {
        UnusableReason::ImportedPhrase
    } else if NetworkId::from_catalog_id(&account.network_id).is_none() {
        UnusableReason::OtherNetwork
    } else if is_ledger(account) {
        UnusableReason::Ledger
    } else {
        UnusableReason::NotDerivedHere
    }
}

#[uniffi::export]
impl WalletCore {
    /// Every account the vault holds that mobile keeps unused, in the vault's order. Passive.
    pub fn unusable_accounts(&self) -> Result<Vec<UnusableAccount>, CoreError> {
        self.with_session(false, |session| {
            Ok(session
                .payload
                .kept
                .accounts
                .iter()
                .map(|(_, account)| UnusableAccount {
                    id: account.id.clone(),
                    network_id: account.network_id.clone(),
                    address: account.address.clone(),
                    short_address: address_label(&account.address),
                    reason: reason(account, &session.payload.kept),
                })
                .collect())
        })
    }
}
