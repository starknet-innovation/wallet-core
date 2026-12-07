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

use std::sync::{Arc, Mutex, MutexGuard, Weak};

use wallet_core::privacy::plan::{PrivacyHost, PrivacyReadPlan as Plan};
use wallet_core::SecretFelt;

use super::multisig_key::KeyBinding;
use super::types::{PrivacyError, PrivacyReply, PrivacyStep};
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
    ) -> Arc<Self> {
        Arc::new(Self {
            core: Arc::downgrade(core),
            account: Account::Software(account_id),
            generation,
            plan: Mutex::new(plan),
            dapp_origin: None,
        })
    }

    pub(super) fn for_multisig(
        core: &Arc<WalletCore>,
        generation: u64,
        plan: Plan,
        binding: KeyBinding,
    ) -> Arc<Self> {
        Arc::new(Self {
            core: Arc::downgrade(core),
            account: Account::Multisig(binding),
            generation,
            plan: Mutex::new(plan),
            dapp_origin: None,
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
        let result = plan.advance(self, reply).map_err(PrivacyError::from)?;
        if !key_held() {
            plan.close();
            return Err(PrivacyError::Locked);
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
}
