//! Token tracking (`wallet_core::portfolio::tokens`, the extension's `settings/preferences.ts`
//! and the side panel's `isHiddenFromHome` / `compareStrkFirst`): the UniFFI shapes and the
//! `TokenPreferences` object, which holds the core's preferences over Bramble's catalogs behind a
//! lock. Identity, the registry and spam are `registry.rs`.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use wallet_core::portfolio::held_tokens::{private_read_tokens, privately_held, CuratedProbe};
use wallet_core::portfolio::tokens as port;
pub use wallet_core::portfolio::tokens::{AddTokenOutcome, HomeRows, TrackedToken};

use super::model::{DisplayCurrency, TokenBalance, TokenConfig};
pub use super::registry::{
    token_config_id, token_glyph, token_spam_reasons, SpamReason, TokenGlyph,
};
use crate::networks::{self, NetworkId};
use crate::CoreError;

/// A tracked token as the Tokens screen lists it.
#[uniffi::remote(Record)]
pub struct TrackedToken {
    pub token: TokenConfig,
    /// `isHiddenFromHome`: user-hidden or likely spam.
    pub hidden_from_home: bool,
    pub likely_spam: bool,
}

/// Home's token list: visible balances, STRK first, and the "N not shown" count.
#[uniffi::remote(Record)]
pub struct HomeRows {
    pub visible: Vec<TokenBalance>,
    pub not_shown: u32,
}

/// Result of adding a token: the stored config and whether spam heuristics hid it.
#[uniffi::remote(Record)]
pub struct AddTokenOutcome {
    pub token: TokenConfig,
    pub hidden_as_spam: bool,
}

/// Tracked tokens, hidden ids, display currency and the explorer-lane choice
/// (`preferences.json`). An unreadable file reads as the extension's defaults; a file from a newer
/// app (unknown schema) also reads as defaults but is never overwritten (`persisted` is `None`),
/// so a downgrade cannot destroy the user's token choices.
#[derive(uniffi::Object)]
pub struct TokenPreferences {
    prefs: Mutex<port::TokenPreferences<'static>>,
    /// `curatedProbe`, one per preferences store as the extension keeps it.
    probe: Mutex<CuratedProbe>,
}

impl TokenPreferences {
    fn prefs(&self) -> MutexGuard<'_, port::TokenPreferences<'static>> {
        self.prefs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn probe(&self) -> MutexGuard<'_, CuratedProbe> {
        self.probe.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The tracked tokens the reviews trust on `network` (`trustedTokens`).
    pub(crate) fn trusted(&self, network: NetworkId) -> Vec<TokenConfig> {
        self.prefs().trusted(network)
    }

    /// Whether `address` is tracked on `network`, under any id.
    pub(crate) fn is_tracked(&self, network: NetworkId, address: &str) -> bool {
        self.prefs().is_tracked(network, address)
    }

    /// A site's token the person approved; `None` when its address is already tracked.
    pub(crate) fn add_from_dapp(
        &self,
        token: TokenConfig,
    ) -> Result<Option<AddTokenOutcome>, CoreError> {
        Ok(self.prefs().add_from_dapp(token)?)
    }

    /// A private balance read's tokens on `network` (`privateReadTokens` over the tracked tokens
    /// and `discovery_candidates`, cut at `limit`) and the curated candidates among them.
    pub(crate) fn private_read(
        &self,
        network: NetworkId,
        limit: usize,
    ) -> (Vec<TokenConfig>, Vec<TokenConfig>) {
        let prefs = self.prefs();
        let tracked: Vec<_> = prefs
            .tracked(network)
            .into_iter()
            .map(|t| t.token)
            .collect();
        let curated = prefs.discovery_candidates(network);
        (private_read_tokens(&tracked, &curated, limit), curated)
    }

    /// `trackPrivatelyHeldTokens` after a private read that covered `curated`: tracks each one
    /// `discovered` (`(token, balance)`) holds, then returns the network's tracked addresses.
    pub(crate) fn track_privately_held<'a>(
        &self,
        network: NetworkId,
        curated: &[TokenConfig],
        discovered: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Vec<String> {
        let mut prefs = self.prefs();
        // The core's totals are non-negative integers, so the filter never refuses one.
        let held = privately_held(curated, discovered).unwrap_or_default();
        prefs.track_held(network, &held);
        let tracked = prefs.tracked(network).into_iter();
        tracked.map(|t| t.token.address).collect()
    }

    /// `explorerFallbackAllowed` given whether `network` has an RPC override. Not exported: the
    /// wallet holds the override, so the host asks the wallet (`rpc_override.rs`).
    pub(crate) fn explorer_fallback_allowed(&self, network: NetworkId, rpc_override: bool) -> bool {
        self.prefs()
            .explorer_fallback_allowed(network, rpc_override)
    }
}

#[uniffi::export]
impl TokenPreferences {
    #[uniffi::constructor]
    pub fn new(persisted: Option<String>) -> Arc<Self> {
        Arc::new(Self {
            prefs: Mutex::new(port::TokenPreferences::new(
                persisted,
                networks::catalogs(),
                super::PORTFOLIO_POLICY,
            )),
            probe: Mutex::new(CuratedProbe::new(super::HELD_TOKEN_PROBE)),
        })
    }

    /// Tracked tokens on one network, in stored order (`tokensFlow`).
    pub fn tracked(&self, network: NetworkId) -> Vec<TrackedToken> {
        self.prefs().tracked(network)
    }

    /// The tracked tokens on `network` the Send review treats as known token contracts
    /// (`trustedTokens`): every one except those the spam heuristic flags. Pass to
    /// `TransferRequest.tracked_tokens`.
    pub fn trusted_token_addresses(&self, network: NetworkId) -> Vec<String> {
        self.prefs().trusted_token_addresses(network)
    }

    /// `setTokenHidden`.
    pub fn set_hidden(&self, token_id: String, hidden: bool) -> Result<(), CoreError> {
        Ok(self.prefs().set_hidden(token_id, hidden)?)
    }

    /// `upsertToken` then, for a likely-spam token, `setTokenHidden(true)` (`handleAddToken`).
    pub fn add(&self, token: TokenConfig) -> Result<AddTokenOutcome, CoreError> {
        Ok(self.prefs().add(token)?)
    }

    /// `withoutToken`: removes a token and its hidden flag, and remembers the removal so held
    /// tokens are not tracked again until it is added again. Refuses a built-in token ("Built-in
    /// tokens can't be removed") and an unknown id ("Token not found").
    pub fn remove(&self, token_id: String) -> Result<(), CoreError> {
        Ok(self.prefs().remove(token_id)?)
    }

    /// `visibleHomeBalances` sorted by `compareStrkFirst`, and the "N not shown" count.
    pub fn home_rows(&self, balances: Vec<TokenBalance>) -> HomeRows {
        self.prefs().home_rows(balances)
    }

    pub fn display_currency(&self) -> DisplayCurrency {
        self.prefs().display_currency()
    }

    pub fn set_display_currency(&self, currency: DisplayCurrency) {
        self.prefs().set_display_currency(currency);
    }

    /// Registry tokens not yet tracked on the network (`handleDetectTokens`' candidates).
    pub fn discovery_candidates(&self, network: NetworkId) -> Vec<TokenConfig> {
        self.prefs().discovery_candidates(network)
    }

    /// `curatedProbe`: whether this balance read for `scope` should also read the curated tokens
    /// (`discovery_candidates`, in a read of their own through `balance_requests` and
    /// `discovery_judge`). `scope` names the unlock session, network and account, so the first
    /// read after an unlock or a switch probes; then every ten minutes, or on the person's refresh
    /// (`forced`) at most once a minute. `now_ms` is the host's monotonic clock.
    pub fn curated_probe_due(&self, scope: String, now_ms: u64, forced: bool) -> bool {
        self.probe().due(&scope, now_ms, forced)
    }

    /// Records a curated read for `scope` that completed. Not after a failed read, so the next
    /// one probes again.
    pub fn curated_probe_ran(&self, scope: String, now_ms: u64) {
        self.probe().ran(&scope, now_ms);
    }

    /// `trackHeldCuratedTokens`: tracks each curated candidate in `held` (the addresses
    /// `discovery_judge` found with a balance) unless the person removed it, and returns those
    /// tracked; save the preferences after a non-empty result. A token the cap refuses is skipped.
    pub fn track_held(&self, network: NetworkId, held: Vec<String>) -> Vec<TokenConfig> {
        self.prefs().track_held(network, &held)
    }

    /// Whether the stored file came from a newer app and must not be overwritten.
    pub fn read_only(&self) -> bool {
        self.prefs().read_only()
    }

    /// The `preferences.json` document, or `None` when the file must be left untouched.
    pub fn persisted(&self) -> Option<String> {
        self.prefs().persisted()
    }
}
