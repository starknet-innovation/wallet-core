//! The privacy `WalletCore` entry point and its crate-private viewing-key accessor, so `wallet.rs`
//! keeps only vault-security's session model. No I/O: the plan derives the viewing key per request
//! body, under the generation recorded here, from the vault record it names (never an index).

use std::sync::atomic::Ordering;
use std::sync::Arc;

use wallet_core::SecretFelt;

use super::config;
use super::plan::{PrivacyReadPlan, TokenUpkeep};
use super::types::PrivacyError;
use crate::networks;
use crate::portfolio::tokens::TokenPreferences;
use crate::wallet::WalletCore;
use crate::wallet_accounts::signing_record;
use crate::{felt, kms, CoreError};

impl WalletCore {
    /// Derives the scoped STRK20 viewing key of the record `account_id` from its key (derived from
    /// the phrase or imported, `VaultPayload::signing_key`), only while the session generation
    /// (`lock_epoch`) is still `generation` and the record still passes the signing gate
    /// (a known record in a vault not waiting for discovery, any family, as the extension's
    /// `deriveVaultStrk20ViewingKey`). Checked under the session mutex held for the whole derivation, so a lock cannot
    /// interleave; passive (never renews). `Err(CoreError::Locked)` otherwise. Never exported: it
    /// backs the read plan's `PrivacyHost::viewing_key` (privacy/plan.rs), and the key, zeroizing,
    /// goes straight into one request body in the shared core.
    pub(crate) fn plan_viewing_key(
        &self,
        generation: u64,
        account_id: &str,
        chain_id: &str,
        pool_address: &str,
    ) -> Result<SecretFelt, CoreError> {
        self.plan_viewing_key_bound(generation, account_id, chain_id, pool_address, None)
    }

    pub(crate) fn plan_viewing_key_bound(
        &self,
        generation: u64,
        account_id: &str,
        chain_id: &str,
        pool_address: &str,
        origin: Option<&str>,
    ) -> Result<SecretFelt, CoreError> {
        self.with_session(false, |session| {
            if self.lock_epoch.load(Ordering::SeqCst) != generation
                || !crate::dapp_multisig::still_granted(
                    self.data_dir(),
                    session,
                    account_id,
                    origin,
                )
            {
                return Err(CoreError::Locked);
            }
            let payload = &session.payload;
            let record = signing_record(payload, account_id).map_err(|_| CoreError::Locked)?;
            let (pair, _) = payload.signing_key(record)?;
            kms::scoped_viewing_key(&pair.private_key, chain_id, pool_address)
        })
    }
}

impl WalletCore {
    pub(crate) fn prepare_privacy_disclosure(
        self: &Arc<Self>,
        account_id: String,
        tokens: Option<Vec<String>>,
        preferences: Option<Arc<TokenPreferences>>,
    ) -> Result<Arc<PrivacyReadPlan>, PrivacyError> {
        let (network, address, generation, ledger) = self
            .with_session(false, |session| {
                let payload = &session.payload;
                Ok(signing_record(payload, &account_id).map(|record| {
                    (
                        record.network(),
                        record.address.clone(),
                        self.lock_epoch.load(Ordering::SeqCst),
                        crate::ledger::record_device(record).is_some(),
                    )
                }))
            })
            .map_err(|_| PrivacyError::Locked)?
            .map_err(|_| PrivacyError::UnknownAccount)?;
        // Its viewing key would come from the account key, which a Ledger account never has.
        if ledger {
            return Err(PrivacyError::LedgerAccount);
        }
        let route = if tokens.is_some() {
            wallet_core::privacy::config::route_for(&config::routing().routes, network).cloned()
        } else {
            config::route_for(network)
        }
        .ok_or(PrivacyError::NotConfigured)?;
        let address = felt::parse_non_zero(&address).ok_or(PrivacyError::UnknownAccount)?;
        let plan = wallet_core::privacy::plan::PrivacyReadPlan::new(
            networks::info(network),
            account_id.clone(),
            address,
            route,
            config::routing().limits.clone(),
        )?;
        let (plan, upkeep) = match (tokens, preferences) {
            (Some(tokens), _) => (plan.for_disclosure(tokens)?, None),
            (None, Some(preferences)) => {
                let (plan, upkeep) = TokenUpkeep::read(preferences, network, plan)?;
                (plan, Some(upkeep))
            }
            (None, None) => (plan, None),
        };
        Ok(PrivacyReadPlan::new(
            self, account_id, generation, plan, upkeep,
        ))
    }
}

#[uniffi::export]
impl WalletCore {
    /// Opens a private-balance read for an unlocked wallet account over the tracked tokens on
    /// its network and the curated untracked ones (`privateReadTokens`). When it finishes, a
    /// curated token held privately is tracked in `preferences` and the state's balances name
    /// tracked tokens alone (`trackPrivatelyHeldTokens`); save `preferences.persisted()` then.
    pub fn prepare_privacy_read(
        self: Arc<Self>,
        account_id: String,
        preferences: Arc<TokenPreferences>,
    ) -> Result<Arc<PrivacyReadPlan>, PrivacyError> {
        self.prepare_privacy_disclosure(account_id, None, Some(preferences))
    }
}
