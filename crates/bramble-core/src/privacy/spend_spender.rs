//! Who a private spend draws from: a single-signer account, or an Argent multisig whose shared
//! viewing key this wallet holds. The review (reads, price, quote) is the same for both; only a
//! single-signer account proves and relays in the session, and a multisig hands the frozen terms
//! to its CallSet preparation (`confirm_multisig`).

use std::sync::{Arc, Weak};

use wallet_core::privacy::plan::PrivacyHost;
use wallet_core::{Felt, SecretFelt};

use super::multisig_key::KeyBinding;
use super::types::PrivacyError;
use crate::multisig_rpc::MultisigAuthorityRead;
use crate::send::wallet_ext::PlanAccount;
use crate::{NetworkId, WalletCore};

pub(super) enum Spender {
    Account(PlanAccount),
    Multisig(MultisigSpender),
}

pub(super) struct MultisigSpender {
    pub id: String,
    pub network: NetworkId,
    pub address: Felt,
    pub generation: u64,
    pub binding: KeyBinding,
    pub read: Arc<MultisigAuthorityRead>,
}

impl Spender {
    pub fn network(&self) -> NetworkId {
        match self {
            Self::Account(acting) => acting.network,
            Self::Multisig(multisig) => multisig.network,
        }
    }

    pub fn account_id(&self) -> &str {
        match self {
            Self::Account(acting) => &acting.account_id,
            Self::Multisig(multisig) => &multisig.id,
        }
    }

    pub fn address(&self) -> Felt {
        match self {
            Self::Account(acting) => acting.account.address,
            Self::Multisig(multisig) => multisig.address,
        }
    }

    pub fn generation(&self) -> u64 {
        match self {
            Self::Account(acting) => acting.generation,
            Self::Multisig(multisig) => multisig.generation,
        }
    }

    /// The single-signer account, for the steps only it takes: proving and relaying here.
    pub fn account(&self) -> Result<&PlanAccount, PrivacyError> {
        match self {
            Self::Account(acting) => Ok(acting),
            Self::Multisig(_) => Err(PrivacyError::OutOfOrder),
        }
    }

    pub fn viewing_key(&self, core: &WalletCore, chain: &str, pool: &str) -> Option<SecretFelt> {
        match self {
            Self::Account(acting) => core
                .plan_viewing_key(acting.generation, &acting.account_id, chain, pool)
                .ok(),
            Self::Multisig(multisig) if multisig.binding.matches_route(chain, pool) => {
                core.multisig_viewing_key(multisig.generation, &multisig.binding)
            }
            Self::Multisig(_) => None,
        }
    }
}

/// The balance read's key, for either spender. Re-reads the wallet on every call.
pub(super) struct ReadHost<'a> {
    pub core: &'a Weak<WalletCore>,
    pub spender: &'a Spender,
}

impl PrivacyHost for ReadHost<'_> {
    fn viewing_key(&self, chain_id: &str, pool_address: &str) -> Option<SecretFelt> {
        let core = self.core.upgrade()?;
        self.spender.viewing_key(&core, chain_id, pool_address)
    }
}
