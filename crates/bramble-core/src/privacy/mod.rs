//! STRK20 privacy: private balance discovery, the Home and Receive gates, and the proof
//! preparation session. The mobile journeys are advertised through `privacy_capabilities()`.
//!
//! The rules are `wallet_core::privacy`'s. What stays here is Bramble's: the routing loader and
//! its debug override (`config`), the FFI object around the core's plan (`plan`), the
//! session-checked viewing-key accessor behind it (`wallet_ext`), the UniFFI shapes (`types`), and
//! the exports below, which pass the core Bramble's catalog and routing.
//!
//! The viewing key never crosses FFI as a value. It exists only while one discovery body is built
//! (in the shared core's plan, which asks `plan::PrivacyReadPlan`'s `PrivacyHost` for it), and
//! leaves the device only inside that opaque body, for the configured non-OHTTP discovery URL
//! (docs/privacy.md §1.1).

mod activity;
pub(crate) mod callsets;
pub(crate) mod config;
pub(crate) mod maturity;
pub(crate) mod multisig_key;
pub(crate) mod plan;
pub(crate) mod private_invoke;
mod proof_host;
mod proof_open;
pub(crate) mod proof_session;
pub(crate) mod proof_steps;
mod proof_submission;
pub(crate) mod shadow;
pub(crate) mod shadow_balances;
pub(crate) mod shadow_commitment;
pub(crate) mod shadow_sweep;
mod shield;
pub(crate) mod shield_plan;
pub(crate) mod spend;
mod spend_checks;
mod spend_quote;
mod spend_spender;
pub(crate) mod spend_types;
pub(crate) mod sponsored_shield;
pub(crate) mod types;
mod wallet_ext;

use types::{
    HomePrivateRow, PoolNotice, PrivacyCapabilities, PrivacyEntry, PrivacyReading, PrivacyState,
    PrivacyStatus, PrivateLine, ShieldTile, TokenDetailPrivacy, UnifiedBalance,
};
use wallet_core::privacy::{gates, home};

use crate::networks::{self, NetworkId};
use crate::portfolio::model::TokenBalance;
use crate::send::types::DeploymentState;
use crate::WalletCore;

fn routes() -> &'static [config::Route] {
    &config::routing().routes
}

/// Whether `network` has plain (non-OHTTP) privacy routing, so a read plan can exist for it.
#[uniffi::export]
pub fn privacy_configured(network: NetworkId) -> bool {
    config::route_for(network).is_some()
}

/// DEBUG builds only: points `network`'s discovery service at `url` for this process, or with
/// `None` restores the generated URL. The URL must pass the rules the generated routing does
/// (`https`, at most 2048 bytes, no credentials, query, fragment or trailing slash), and the
/// network must already be routed, so an override never re-enables Sepolia or an OHTTP network.
/// A release build of the core refuses every call with `OverrideUnavailable`. Hosts call this
/// only from a DEBUG launch argument or environment variable (mobile/README.md), before any read;
/// a plan already prepared keeps the URL it was prepared with. Once the first read starts,
/// setting or clearing an override returns `OverrideUnavailable` for the rest of the process.
#[uniffi::export]
pub fn set_privacy_discovery_override(
    network: NetworkId,
    url: Option<String>,
) -> Result<(), types::PrivacyError> {
    config::set_override(network, url.as_deref()).map_err(|refusal| match refusal {
        config::OverrideRefusal::Unavailable => types::PrivacyError::OverrideUnavailable,
        config::OverrideRefusal::NotRouted => types::PrivacyError::NotConfigured,
        config::OverrideRefusal::InvalidUrl => types::PrivacyError::InvalidEndpoint,
    })
}

/// The discovery URL a read on `network` would post to now (the generated one, or a DEBUG
/// override); `None` when the network is not routed. Public routing only; carries no key.
#[uniffi::export]
pub fn privacy_discovery_url(network: NetworkId) -> Option<String> {
    config::route_for(network).map(|route| route.discovery_url)
}

/// Which privacy writes this core version supports. A wallet's screens gate on its core's
/// `WalletCore::strk20_capabilities`, which a DEBUG build can override; this never changes.
#[uniffi::export]
pub fn privacy_capabilities() -> PrivacyCapabilities {
    wallet_core::privacy::CAPABILITIES
}

/// Longest `Post` reply the core parses. Hosts stop reading at this many bytes and report a longer
/// reply as a transport failure.
#[uniffi::export]
pub fn max_privacy_response_bytes() -> u64 {
    wallet_core::privacy::MAX_RESPONSE_BYTES as u64
}

/// The Home Shield tile. `strk_funded`: the loaded public STRK balance is above zero; `None`
/// while it has not loaded. Only the tile's accessible name depends on it (`FundFirst`).
#[uniffi::export]
pub fn shield_tile(
    network: NetworkId,
    deployment: DeploymentState,
    strk_funded: Option<bool>,
    reading: PrivacyReading,
) -> ShieldTile {
    gates::shield_tile(
        networks::all(),
        routes(),
        network,
        deployment,
        strk_funded,
        reading,
    )
}

/// A Home row's private line. A reading from another network is ignored.
#[uniffi::export]
pub fn private_line(
    network: NetworkId,
    deployment: DeploymentState,
    reading: PrivacyReading,
    token_address: String,
    state: Option<PrivacyState>,
) -> PrivateLine {
    gates::private_line(
        networks::all(),
        routes(),
        network,
        deployment,
        reading,
        &token_address,
        state.as_ref(),
    )
}

/// Receive's "Public transfers only" notice.
#[uniffi::export]
pub fn receive_pool_notice(
    deployment: DeploymentState,
    strk_funded: Option<bool>,
    reading: PrivacyReading,
) -> PoolNotice {
    gates::receive_pool_notice(deployment, strk_funded, reading)
}

/// Where a privacy entry point leads on mobile. `after_read` is false on the tap and true once the
/// host has run the read a `Discovering` answer asked for. `strk_funded` is the loaded public STRK
/// balance being above zero, `None` while it has not loaded: only a loaded zero turns an
/// undeployed account's `Deploy` blocker into `Fund`. The extension's "Send in Shield mode" and
/// "activation" are `Shield` and `Activate` once `privacy_capabilities()` allows them, the
/// `Unsupported` blocker before.
#[uniffi::export]
pub fn privacy_entry(
    network: NetworkId,
    deployment: DeploymentState,
    strk_funded: Option<bool>,
    reading: PrivacyReading,
    after_read: bool,
) -> PrivacyEntry {
    wallet_core::privacy::privacy_entry(
        routes(),
        network,
        deployment,
        strk_funded,
        reading,
        after_read,
    )
}

/// Token detail's private summary and action. A reading from another network is ignored.
#[uniffi::export]
pub fn token_detail_privacy(
    network: NetworkId,
    deployment: DeploymentState,
    reading: PrivacyReading,
    token_address: String,
    state: Option<PrivacyState>,
) -> TokenDetailPrivacy {
    gates::token_detail(
        networks::all(),
        routes(),
        network,
        deployment,
        reading,
        &token_address,
        state.as_ref(),
    )
}

/// The private-balances row under Home's token list: the retry, the no-pool answer, or none.
#[uniffi::export]
pub fn home_private_row(network: NetworkId, reading: PrivacyReading) -> HomePrivateRow {
    gates::home_private_row(routes(), network, reading)
}

/// The header's private-data freshness on Home.
#[uniffi::export]
pub fn privacy_status(network: NetworkId, reading: PrivacyReading) -> PrivacyStatus {
    gates::status(routes(), network, reading)
}

/// Whether Home shows "Includes shielded balances".
#[uniffi::export]
pub fn shielded_balances_included(
    reading: PrivacyReading,
    state: Option<PrivacyState>,
    hidden_token_addresses: Vec<String>,
) -> bool {
    wallet_core::privacy::shielded_balances_included(
        reading,
        state.as_ref(),
        &hidden_token_addresses,
    )
}

/// Home rows with private value summed in, the list the hero total is computed from: the
/// portfolio's visible Home rows (`HomeRows.visible`) with each private balance added by token id.
#[uniffi::export]
pub fn unified_home_balances(
    network: NetworkId,
    visible: Vec<TokenBalance>,
    hidden_token_addresses: Vec<String>,
    reading: PrivacyReading,
    state: Option<PrivacyState>,
) -> Vec<UnifiedBalance> {
    home::unified(
        networks::all(),
        network,
        &visible,
        &hidden_token_addresses,
        reading,
        state.as_ref(),
    )
}

/// The STRK20 write a core entry point leads to. Every write entry checks it against the core's
/// capabilities before it prepares, signs, shares or submits anything, so a mis-gated screen
/// cannot reach a write while `privacy_capabilities()` says no. Reads stay ungated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Strk20Write {
    Register,
    Shield,
    SendPrivately,
    Unshield,
}

impl Strk20Write {
    fn allowed(self, capabilities: PrivacyCapabilities) -> bool {
        match self {
            Self::Register => capabilities.can_register,
            Self::Shield => capabilities.can_shield,
            Self::SendPrivately => capabilities.can_send_privately,
            Self::Unshield => capabilities.can_unshield,
        }
    }

    /// A reviewed pool action's write: a deposit shields, a withdrawal unshields, and every
    /// other spend from the private balance (notes, invokes, shadow invokes) sends privately.
    pub(crate) fn of_action(action: &wallet_core::privacy::proof::ReviewedAction) -> Self {
        use wallet_core::privacy::proof::ReviewedAction as Action;
        match action {
            Action::Register => Self::Register,
            Action::Deposit { .. } => Self::Shield,
            Action::Withdraw { .. } => Self::Unshield,
            Action::Transfer { .. }
            | Action::OpenTransfer { .. }
            | Action::Invoke { .. }
            | Action::ShadowInvoke { .. } => Self::SendPrivately,
        }
    }
}

impl From<callsets::Strk20CallSetKind> for Strk20Write {
    fn from(kind: callsets::Strk20CallSetKind) -> Self {
        use callsets::Strk20CallSetKind as Kind;
        match kind {
            Kind::Register => Self::Register,
            Kind::Deposit => Self::Shield,
            Kind::Transfer => Self::SendPrivately,
            Kind::Withdraw => Self::Unshield,
        }
    }
}

impl From<spend_types::Strk20SpendKind> for Strk20Write {
    fn from(kind: spend_types::Strk20SpendKind) -> Self {
        match kind {
            spend_types::Strk20SpendKind::PrivateSend => Self::SendPrivately,
            spend_types::Strk20SpendKind::Unshield => Self::Unshield,
        }
    }
}

/// What a core keeps for STRK20 privacy across plans, in memory only.
pub(crate) struct CoreState {
    pub capabilities: std::sync::Mutex<PrivacyCapabilities>,
    pub pool_keys: plan::PoolKeys,
}

impl Default for CoreState {
    fn default() -> Self {
        Self {
            capabilities: std::sync::Mutex::new(wallet_core::privacy::CAPABILITIES),
            pool_keys: plan::PoolKeys::default(),
        }
    }
}

impl crate::WalletCore {
    /// Whether this core accepts `write`: its `privacy.capabilities`, the shared core's
    /// `CAPABILITIES` unless a test hook (`testing::set_capabilities`) replaced them.
    pub(crate) fn strk20_allows(&self, write: Strk20Write) -> bool {
        write.allowed(*crate::wallet::guard(&self.privacy.capabilities))
    }

    /// Sets the capabilities when `debug`; refuses, changing nothing, otherwise.
    fn override_capabilities(
        &self,
        capabilities: PrivacyCapabilities,
        debug: bool,
    ) -> Result<(), crate::CoreError> {
        if !debug {
            return Err(crate::CoreError::InvalidInput {
                reason: "privacy capability overrides are debug-only".into(),
            });
        }
        *crate::wallet::guard(&self.privacy.capabilities) = capabilities;
        Ok(())
    }

    /// `strk20_allows` as the CallSet and key exports' refusal.
    pub(crate) fn require_strk20(&self, write: Strk20Write) -> Result<(), crate::CoreError> {
        if self.strk20_allows(write) {
            return Ok(());
        }
        Err(crate::CoreError::InvalidInput {
            reason: "unsupported STRK20 action".into(),
        })
    }
}

#[uniffi::export]
impl WalletCore {
    /// The STRK20 writes this core accepts now: `privacy_capabilities()` unless a DEBUG build's
    /// `debug_set_privacy_capabilities` replaced them. Hosts gate write screens on this, so app
    /// and core agree.
    pub fn strk20_capabilities(&self) -> PrivacyCapabilities {
        *crate::wallet::guard(&self.privacy.capabilities)
    }

    /// DEBUG builds of the core only (`debug_assertions`): replaces the STRK20 writes this core
    /// accepts until it is dropped, for the apps' DEBUG capability switch. Exported in every
    /// profile so the bindings match, but a release build refuses every call and changes nothing:
    /// it cannot enable a write, and its gate stays the shared core's `CAPABILITIES`.
    pub fn debug_set_privacy_capabilities(
        &self,
        capabilities: PrivacyCapabilities,
    ) -> Result<(), crate::CoreError> {
        self.override_capabilities(capabilities, cfg!(debug_assertions))
    }
}

/// Test-only hooks; not part of the FFI surface, and compiled only for tests.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing {
    /// Parses a routing file as the loader does and says which networks it routes.
    pub fn routed_networks(text: &str) -> Option<Vec<crate::networks::NetworkId>> {
        super::config::parse(text).map(|r| r.routes.iter().map(|route| route.network).collect())
    }

    /// Replaces the STRK20 writes `core` accepts, which production takes from the shared core's
    /// `CAPABILITIES` (all off until a mainnet smoke passes), so tests can drive the writes.
    pub fn set_capabilities(core: &crate::WalletCore, capabilities: super::PrivacyCapabilities) {
        *crate::wallet::guard(&core.privacy.capabilities) = capabilities;
    }

    /// Every STRK20 write on.
    pub const ALL: super::PrivacyCapabilities = super::PrivacyCapabilities {
        can_register: true,
        can_shield: true,
        can_send_privately: true,
        can_unshield: true,
    };
}

pub use sponsored_shield::{
    Strk20SponsoredShieldPlan, Strk20SponsoredShieldReply, Strk20SponsoredShieldReview,
    Strk20SponsoredShieldStep,
};

#[cfg(test)]
mod capability_override_tests {
    use std::sync::Arc;

    #[test]
    fn a_release_core_refuses_a_capability_override_and_keeps_its_capabilities() {
        struct Clock;
        impl crate::HostClock for Clock {
            fn monotonic_ms(&self) -> u64 {
                0
            }
            fn boot_id(&self) -> String {
                "boot".into()
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_string_lossy().into();
        let core = crate::WalletCore::new(path, Arc::new(Clock)).unwrap();
        let all = super::testing::ALL;
        assert!(core.override_capabilities(all, false).is_err());
        let production = wallet_core::privacy::CAPABILITIES;
        assert_eq!(core.strk20_capabilities(), production);
        core.override_capabilities(all, true).unwrap();
        assert_eq!(core.strk20_capabilities(), super::testing::ALL);
    }
}
