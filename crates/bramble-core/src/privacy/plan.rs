//! `PrivacyReadPlan`: mobile's FFI object around `wallet_core::privacy::plan::PrivacyReadPlan`,
//! the core-owned state machine for one private-balance read, in the extension's `stateResponse`
//! order (docs/privacy.md §3): chain id, the pool's key for the account (another wallet's ends
//! the read `OtherWallet`), preflight, note discovery when registered, pool fee. The host relays
//! opaque bodies and replies; it cannot pick a URL, reorder a step, or see the viewing key, which
//! is re-derived for every `Post` and the pool-key comparison, and never stored here.
//!
//! The wrapper holds what ties a read to this wallet: the vault record it reads for, the session
//! generation it was prepared in, and the plan's `PrivacyHost` (`impl PrivacyHost for
//! PrivacyReadPlan` below), which derives the key through `WalletCore::plan_viewing_key`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use wallet_core::js::felt::same_felt;
use wallet_core::privacy::plan::{PrivacyHost, PrivacyReadPlan as Plan};
use wallet_core::{Felt, SecretFelt};

use super::multisig_key::KeyBinding;
use super::types::{PrivacyError, PrivacyReply, PrivacyStep};
use crate::networks::NetworkId;
use crate::portfolio::model::TokenConfig;
use crate::portfolio::tokens::TokenPreferences;
use crate::wallet::WalletCore;

/// One read. Closed on lock, backgrounding, or a scope change; a new read means a new plan.
#[derive(uniffi::Object)]
pub struct PrivacyReadPlan {
    core: Weak<WalletCore>,
    account: Account,
    /// The session generation (`lock_epoch`) the plan was prepared in.
    generation: u64,
    plan: Mutex<Plan>,
    pub(crate) dapp_origin: Option<String>,
    upkeep: Option<TokenUpkeep>,
}

/// The preferences a balance read tracks privately held curated tokens in.
pub(crate) struct TokenUpkeep {
    pub preferences: Arc<TokenPreferences>,
    pub network: NetworkId,
    /// The curated untracked tokens the read covers (`untrackedCuratedTokens`).
    pub curated: Vec<TokenConfig>,
}

impl TokenUpkeep {
    /// Opens `plan` over the tracked tokens and curated ones (`privateReadTokens`).
    pub(crate) fn read(
        preferences: Arc<TokenPreferences>,
        network: NetworkId,
        plan: Plan,
    ) -> Result<(Plan, Self), PrivacyError> {
        let limit = super::config::routing().limits.balances;
        let (tokens, curated) = preferences.private_read(network, limit);
        let tokens = tokens.into_iter().map(|t| wallet_core::catalog::TokenInfo {
            address: t.address,
            decimals: t.decimals,
            name: t.name,
            symbol: t.symbol,
        });
        let plan = plan.with_tokens(tokens.collect())?;
        let upkeep = Self {
            preferences,
            network,
            curated,
        };
        Ok((plan, upkeep))
    }

    /// Tracks the privately held curated tokens and keeps only the tracked tokens' balances.
    fn finish(&self, state: &mut wallet_core::privacy::types::PrivacyState) {
        let discovered = state.balances.iter();
        let discovered = discovered.map(|b| (b.token_address.as_str(), b.balance.as_str()));
        let tracked =
            self.preferences
                .track_privately_held(self.network, &self.curated, discovered);
        let is_tracked = |address: &str| tracked.iter().any(|t| same_felt(t, address));
        state.balances.retain(|b| is_tracked(&b.token_address));
    }
}

/// Pool keys that matched this wallet's own, by `"<chain_id>:<pool>:<address>"` (the extension's
/// `poolKeyCache`, which also keeps another wallet's; this keeps only a match). In memory for the
/// core's life: a pool's key is write-once, and every read still compares it with the own key.
#[derive(Default)]
pub(crate) struct PoolKeys(Mutex<BTreeMap<String, Felt>>);

impl PoolKeys {
    fn get(&self, chain_id: &str, pool_address: &str, address: &Felt) -> Option<Felt> {
        let keys = crate::wallet::guard(&self.0);
        keys.get(&pool_key_id(chain_id, pool_address, address))
            .copied()
    }

    fn insert(&self, chain_id: &str, pool_address: &str, address: &Felt, key: Felt) {
        let id = pool_key_id(chain_id, pool_address, address);
        crate::wallet::guard(&self.0).insert(id, key);
    }
}

/// The pool and address are spelled canonically, so padding cannot split or merge an entry.
fn pool_key_id(chain_id: &str, pool_address: &str, address: &Felt) -> String {
    let pool = wallet_core::felt::parse(pool_address).map_or_else(
        || pool_address.to_owned(),
        |p| wallet_core::felt::canonical(&p),
    );
    format!(
        "{chain_id}:{pool}:{}",
        wallet_core::felt::canonical(address)
    )
}

enum Account {
    Software(String),
    Multisig(KeyBinding),
}

impl PrivacyReadPlan {
    pub(crate) fn new(
        core: &Arc<WalletCore>,
        account_id: String,
        generation: u64,
        plan: Plan,
        upkeep: Option<TokenUpkeep>,
    ) -> Arc<Self> {
        Arc::new(Self {
            core: Arc::downgrade(core),
            account: Account::Software(account_id),
            generation,
            plan: Mutex::new(plan),
            dapp_origin: None,
            upkeep,
        })
    }

    pub(super) fn for_multisig(
        core: &Arc<WalletCore>,
        generation: u64,
        plan: Plan,
        binding: KeyBinding,
        upkeep: TokenUpkeep,
    ) -> Arc<Self> {
        Arc::new(Self {
            core: Arc::downgrade(core),
            account: Account::Multisig(binding),
            generation,
            plan: Mutex::new(plan),
            dapp_origin: None,
            upkeep: Some(upkeep),
        })
    }

    pub(crate) fn advance_core(
        &self,
        reply: PrivacyReply,
    ) -> Result<wallet_core::privacy::types::PrivacyStep, PrivacyError> {
        let mut plan = self.lock_plan();
        let Some(core) = self.core.upgrade() else {
            plan.close();
            return Err(PrivacyError::PlanClosed);
        };
        // A shared key can be replaced or put in conflict mid-read: hold it before and after.
        let key_held = || match &self.account {
            Account::Software(_) => true,
            Account::Multisig(binding) => core
                .multisig_viewing_key(self.generation, binding)
                .is_some(),
        };
        if !key_held() {
            plan.close();
            return Err(PrivacyError::Locked);
        }
        let starting = matches!(reply, PrivacyReply::Start { .. });
        let mut result = plan.advance(self, reply).map_err(PrivacyError::from)?;
        if starting {
            super::config::start_read();
        }
        if !key_held() {
            plan.close();
            return Err(PrivacyError::Locked);
        }
        // The preferences lock is taken after the plan's is released, never under the session's.
        drop(plan);
        if let (Some(upkeep), wallet_core::privacy::types::PrivacyStep::Finished { state }) =
            (&self.upkeep, &mut result)
        {
            upkeep.finish(state);
        }
        Ok(result)
    }

    fn lock_plan(&self) -> MutexGuard<'_, Plan> {
        // A poisoned lock means a panic mid-step: close the plan rather than continue.
        self.plan.lock().unwrap_or_else(|poisoned| {
            let mut guard = poisoned.into_inner();
            guard.close();
            guard
        })
    }
}

#[uniffi::export]
impl PrivacyReadPlan {
    /// Feeds the last reply and returns the next step. A reply whose id is not the one outstanding,
    /// or a reply kind the current step does not expect, returns `OutOfOrder` and closes the plan.
    /// `Finished` and `Failed` close it too.
    pub fn advance(&self, reply: PrivacyReply) -> Result<PrivacyStep, PrivacyError> {
        self.advance_core(reply).map(PrivacyStep::from)
    }

    /// Stops the plan and drops its cursor and totals. Idempotent.
    ///
    /// Exported as `cancel`: Kotlin's generated `AutoCloseable.close()` (which frees the handle)
    /// would otherwise clash with it.
    #[uniffi::method(name = "cancel")]
    pub fn close(&self) {
        self.lock_plan().close();
    }
}

/// The wallet behind the read. Every call re-reads the wallet through the weak reference; a
/// dropped wallet is a moved session, and the plan fails `Locked`.
impl PrivacyHost for PrivacyReadPlan {
    fn viewing_key(&self, chain_id: &str, pool_address: &str) -> Option<SecretFelt> {
        let core = self.core.upgrade()?;
        match &self.account {
            Account::Software(account_id) => core
                .plan_viewing_key_bound(
                    self.generation,
                    account_id,
                    chain_id,
                    pool_address,
                    self.dapp_origin.as_deref(),
                )
                .ok(),
            Account::Multisig(binding) if binding.matches_route(chain_id, pool_address) => {
                core.multisig_viewing_key(self.generation, binding)
            }
            Account::Multisig(_) => None,
        }
    }

    fn remembered_pool_key(
        &self,
        chain_id: &str,
        pool_address: &str,
        address: &Felt,
    ) -> Option<Felt> {
        let core = self.core.upgrade()?;
        core.privacy.pool_keys.get(chain_id, pool_address, address)
    }

    fn remember_pool_key(&self, chain_id: &str, pool_address: &str, address: &Felt, key: Felt) {
        if let Some(core) = self.core.upgrade() {
            core.privacy
                .pool_keys
                .insert(chain_id, pool_address, address, key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_remembered_pool_key_is_scoped_to_its_chain_pool_and_address() {
        let keys = PoolKeys::default();
        let (address, key) = (Felt::from(0xabc_u64), Felt::from(0x999_u64));
        keys.insert("SN_MAIN", "0x5", &address, key);
        let get =
            |chain: &str, pool: &str, address: u64| keys.get(chain, pool, &Felt::from(address));
        assert_eq!(get("SN_SEPOLIA", "0x5", 0xabc), None);
        assert_eq!(get("SN_MAIN", "0x6", 0xabc), None);
        assert_eq!(get("SN_MAIN", "0x5", 0xabd), None);
        assert_eq!(get("SN_MAIN", "0x5", 0xabc), Some(key));
        let padded_pool = format!("0x{:0>64}", "5");
        assert_eq!(get("SN_MAIN", &padded_pool, 0xabc), Some(key));
        let padded_address = wallet_core::felt::parse("0x0000000abc");
        assert_eq!(
            padded_address.and_then(|a| keys.get("SN_MAIN", "0x05", &a)),
            Some(key)
        );
    }
}
