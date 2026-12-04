//! Privacy gates: pure functions over public facts and the wallet's catalogs (the network
//! catalog, `crate::catalog`, and the privacy routes, `config::Route`). Each first computes the
//! extension's own outcome (pinned by `extension-privacy-rules.json` `gates`), then
//! `privacy_entry` applies this core's capabilities, which keep "Send in Shield mode" and
//! "activation" as the `Unsupported` blocker until they are allowed.
//!
//! Sources: `wallet-shell.ts` `shieldTile`, `home-tabs.ts` `privateBreakdownFor`, `receive-view.ts`
//! `privacyPoolNotice` + `flows.ts` `poolNoticeAction`, `token-flows.ts` `tokenDetailFlow` +
//! `privacyActions`, `privacy-ui.ts` `startJourney`/`continueJourney`, `network-status.ts`
//! `privacyDataIssue`, and `privacy-model.ts` `deploymentKnownFromPrivacy`.

use super::config::{route_for, Route};
use super::home::compact;
use super::types::{
    DetailAction, DetailSummary, HomePrivateRow, PoolNotice, PrivacyBlocker, PrivacyReading,
    PrivacyRegistration, PrivacyState, PrivacyStatus, PrivateLine, ShieldTile, TokenDetailPrivacy,
};
use crate::catalog::{network_info, NetworkInfo, TokenInfo};
use crate::portfolio::fiat::portfolio_amount;
use crate::send::types::DeploymentState;
use crate::{felt, NetworkId};

/// The extension's journey outcome before this core's capabilities are applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Blocked(PrivacyBlocker),
    CheckDeployment,
    Discovering,
    /// `openBucketSend(public → private)`.
    OpenShield,
    /// `runActivation`.
    Activate,
}

/// The reading, with an unrouted network always read as the extension's `network` refusal.
pub fn effective(routes: &[Route], network: NetworkId, reading: PrivacyReading) -> PrivacyReading {
    if route_for(routes, network).is_none() {
        PrivacyReading::Unconfigured
    } else {
        reading
    }
}

fn registered(reading: PrivacyReading) -> bool {
    reading
        == PrivacyReading::Settled {
            registration: PrivacyRegistration::Registered,
        }
}

fn is_error(reading: PrivacyReading) -> bool {
    matches!(
        reading,
        PrivacyReading::Failed | PrivacyReading::Unconfigured
    )
}

fn settled(reading: PrivacyReading) -> bool {
    matches!(reading, PrivacyReading::Settled { .. })
}

/// `deploymentKnownFromPrivacy`: a registered reading implies a deployed account.
fn deployed(deployment: DeploymentState, reading: PrivacyReading) -> Option<bool> {
    if registered(reading) {
        return Some(true);
    }
    match deployment {
        DeploymentState::Deployed => Some(true),
        DeploymentState::Undeployed => Some(false),
        DeploymentState::Unknown => None,
    }
}

/// The network's catalog tokens; none for a network the catalog lacks.
fn tokens_of(networks: &[NetworkInfo], network: NetworkId) -> &[TokenInfo] {
    network_info(networks, network).map_or(&[], |info| &info.tokens)
}

fn symbol_of(networks: &[NetworkInfo], network: NetworkId, token_address: &str) -> String {
    let wanted = felt::parse(token_address);
    tokens_of(networks, network)
        .iter()
        .find(|t| wanted.is_some() && felt::parse(&t.address) == wanted)
        .map(|t| t.symbol.clone())
        .unwrap_or_else(|| "Token".into())
}

/// The extension's scope guard: a reading taken on another network never feeds this network's
/// rows (ETH and STRK share addresses on Mainnet and Sepolia, so an address match is not enough).
/// The host also resets the reading synchronously on a network or account switch.
pub fn in_scope(network: NetworkId, state: Option<&PrivacyState>) -> Option<&PrivacyState> {
    state.filter(|state| state.network == network)
}

fn private_formatted(state: Option<&PrivacyState>, token_address: &str) -> String {
    let wanted = felt::parse(token_address);
    state
        .and_then(|state| {
            state
                .balances
                .iter()
                .find(|entry| wanted.is_some() && felt::parse(&entry.token_address) == wanted)
        })
        .map(|entry| entry.formatted.clone())
        .unwrap_or_else(|| "0".into())
}

/// `shieldTile(strkTokenId, privateReady, deploymentKnownFromPrivacy(...), fundedForFees)`.
pub fn shield_tile(
    networks: &[NetworkInfo],
    routes: &[Route],
    network: NetworkId,
    deployment: DeploymentState,
    strk_funded: Option<bool>,
    reading: PrivacyReading,
) -> ShieldTile {
    let reading = effective(routes, network, reading);
    if !tokens_of(networks, network)
        .iter()
        .any(|t| t.symbol == "STRK")
    {
        return ShieldTile::NoStrkToken;
    }
    if reading == PrivacyReading::OtherWallet {
        return ShieldTile::OtherWallet;
    }
    let needs_deploy = deployed(deployment, reading) == Some(false);
    if needs_deploy && strk_funded == Some(false) {
        ShieldTile::FundFirst
    } else if needs_deploy {
        ShieldTile::DeployFirst
    } else if registered(reading) {
        ShieldTile::Ready
    } else {
        ShieldTile::Activate
    }
}

/// `privateBreakdownFor` → `privateBreakdownLine`. The extension still tells `needs-funds` from
/// `undeployed` here, but renders both as the same "Shield" control, so funding is not an input.
pub fn private_line(
    networks: &[NetworkInfo],
    routes: &[Route],
    network: NetworkId,
    deployment: DeploymentState,
    reading: PrivacyReading,
    token_address: &str,
    state: Option<&PrivacyState>,
) -> PrivateLine {
    let reading = effective(routes, network, reading);
    let state = in_scope(network, state);
    if reading == PrivacyReading::Unconfigured {
        return PrivateLine::Unavailable;
    }
    if reading == PrivacyReading::OtherWallet {
        return PrivateLine::OtherWallet;
    }
    if deployed(deployment, reading) == Some(false) {
        return PrivateLine::Shield;
    }
    match reading {
        PrivacyReading::Failed | PrivacyReading::Unconfigured => PrivateLine::Unavailable,
        PrivacyReading::OtherWallet => PrivateLine::OtherWallet,
        PrivacyReading::Idle | PrivacyReading::Loading => PrivateLine::Discovering,
        PrivacyReading::Settled {
            registration: PrivacyRegistration::Unregistered,
        } => PrivateLine::RegisterToStart,
        PrivacyReading::Settled { .. } => PrivateLine::Amount {
            text: format!(
                "{} {}",
                portfolio_amount(private_formatted(state, token_address)),
                symbol_of(networks, network, token_address)
            ),
        },
    }
}

/// `privacyPoolNotice(privacy, poolNoticeAction(...))`; unknown balances count as unfunded.
pub fn receive_pool_notice(
    deployment: DeploymentState,
    strk_funded: Option<bool>,
    reading: PrivacyReading,
) -> PoolNotice {
    if reading
        != (PrivacyReading::Settled {
            registration: PrivacyRegistration::Unregistered,
        })
    {
        return PoolNotice::Hidden;
    }
    if strk_funded != Some(true) {
        PoolNotice::FundFirst
    } else if deployment == DeploymentState::Undeployed {
        PoolNotice::DeployFirst
    } else {
        PoolNotice::Register
    }
}

/// The extension's `startJourney` / `continueJourney` decision. `after_read` is false on the tap
/// and true once the host has run (or joined) the read the journey waits for. An undeployed
/// account whose loaded STRK balance is zero (`strk_funded == Some(false)`) is sent to `Fund`
/// rather than `Deploy`; an unloaded balance (`None`) keeps the deployment path.
pub fn entry_outcome(
    routes: &[Route],
    network: NetworkId,
    deployment: DeploymentState,
    strk_funded: Option<bool>,
    reading: PrivacyReading,
    after_read: bool,
) -> Outcome {
    let reading = effective(routes, network, reading);
    if reading == PrivacyReading::Unconfigured {
        return Outcome::Blocked(PrivacyBlocker::Network);
    }
    // Like `network`, ahead of a deployment offer: deploying would not make privacy available.
    if reading == PrivacyReading::OtherWallet {
        return Outcome::Blocked(PrivacyBlocker::OtherWallet);
    }
    if deployment == DeploymentState::Unknown {
        return Outcome::CheckDeployment;
    }
    if deployed(deployment, reading) == Some(false) {
        let waiting = matches!(reading, PrivacyReading::Idle | PrivacyReading::Loading);
        return if waiting && !after_read {
            Outcome::Discovering
        } else if strk_funded == Some(false) {
            Outcome::Blocked(PrivacyBlocker::Fund)
        } else {
            Outcome::Blocked(PrivacyBlocker::Deploy)
        };
    }
    match reading {
        PrivacyReading::Settled {
            registration: PrivacyRegistration::Registered,
        } => Outcome::OpenShield,
        PrivacyReading::Settled { .. } => Outcome::Activate,
        // Not current: the journey (re)reads before deciding, then explains what it found.
        _ if !after_read => Outcome::Discovering,
        _ => Outcome::Blocked(PrivacyBlocker::Service),
    }
}

/// `tokenDetailFlow`'s private summary and `privacyActions`. Funding is not an input: an
/// undeployed account gets "Shield", and the journey it opens names the prerequisite.
pub fn token_detail(
    networks: &[NetworkInfo],
    routes: &[Route],
    network: NetworkId,
    deployment: DeploymentState,
    reading: PrivacyReading,
    token_address: &str,
    state: Option<&PrivacyState>,
) -> TokenDetailPrivacy {
    let reading = effective(routes, network, reading);
    let state = in_scope(network, state);
    let seen = deployed(deployment, reading);
    // A network with no pool is a final answer, ahead of every other summary.
    let summary = if reading == PrivacyReading::Unconfigured {
        DetailSummary::NotOnThisNetwork
    } else if reading == PrivacyReading::OtherWallet {
        DetailSummary::OtherWallet
    } else if is_error(reading) && deployment != DeploymentState::Undeployed {
        DetailSummary::Retry
    } else if seen != Some(false) && registered(reading) {
        DetailSummary::Amount {
            text: format!(
                "{} {}",
                compact(&private_formatted(state, token_address), None),
                symbol_of(networks, network, token_address)
            ),
        }
    } else if settled(reading) {
        DetailSummary::RegisterToStart
    } else {
        DetailSummary::None
    };
    let action = if matches!(
        reading,
        PrivacyReading::Unconfigured | PrivacyReading::OtherWallet
    ) {
        DetailAction::None
    } else if seen == Some(false) {
        DetailAction::Shield
    } else if is_error(reading) {
        DetailAction::None
    } else if registered(reading) {
        DetailAction::ShieldUnshield
    } else if seen == Some(true) && settled(reading) {
        DetailAction::ShieldFirst
    } else {
        DetailAction::GoPrivate
    };
    TokenDetailPrivacy { summary, action }
}

/// The private-balances row under Home's token list: a network with no pool says so in place of
/// the retry, which no retry would change; a failed read offers the retry.
pub fn home_private_row(
    routes: &[Route],
    network: NetworkId,
    reading: PrivacyReading,
) -> HomePrivateRow {
    match effective(routes, network, reading) {
        PrivacyReading::Unconfigured => HomePrivateRow::NotOnThisNetwork,
        // The extension's `other-wallet` read is an error too, so its row offers the retry.
        PrivacyReading::Failed | PrivacyReading::OtherWallet => HomePrivateRow::Retry,
        _ => HomePrivateRow::None,
    }
}

/// `privacyDataIssue` for the active account on Home.
pub fn status(routes: &[Route], network: NetworkId, reading: PrivacyReading) -> PrivacyStatus {
    match effective(routes, network, reading) {
        PrivacyReading::Failed | PrivacyReading::Unconfigured => PrivacyStatus::Unavailable,
        PrivacyReading::OtherWallet => PrivacyStatus::OtherWallet,
        PrivacyReading::Idle | PrivacyReading::Loading => PrivacyStatus::Refreshing,
        PrivacyReading::Settled { .. } => PrivacyStatus::Current,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::testing::networks;
    use crate::privacy::config::testing::routes;

    const LOADING: PrivacyReading = PrivacyReading::Loading;
    const REGISTERED: PrivacyReading = PrivacyReading::Settled {
        registration: PrivacyRegistration::Registered,
    };

    #[test]
    fn sepolia_is_always_the_network_refusal() {
        let s = NetworkId::Sepolia;
        assert_eq!(
            entry_outcome(
                &routes(),
                s,
                DeploymentState::Deployed,
                None,
                REGISTERED,
                false
            ),
            Outcome::Blocked(PrivacyBlocker::Network)
        );
        assert_eq!(status(&routes(), s, REGISTERED), PrivacyStatus::Unavailable);
        assert_eq!(
            token_detail(
                &networks(),
                &routes(),
                s,
                DeploymentState::Deployed,
                LOADING,
                "0x1",
                None
            )
            .action,
            DetailAction::None
        );
    }

    #[test]
    fn registration_implies_deployment() {
        let m = NetworkId::Mainnet;
        assert_eq!(
            shield_tile(
                &networks(),
                &routes(),
                m,
                DeploymentState::Undeployed,
                Some(false),
                REGISTERED
            ),
            ShieldTile::Ready
        );
        assert_eq!(
            shield_tile(
                &networks(),
                &routes(),
                m,
                DeploymentState::Undeployed,
                Some(false),
                LOADING
            ),
            ShieldTile::FundFirst
        );
        assert_eq!(
            shield_tile(
                &networks(),
                &routes(),
                m,
                DeploymentState::Undeployed,
                None,
                LOADING
            ),
            ShieldTile::DeployFirst
        );
    }

    #[test]
    fn only_a_loaded_empty_strk_balance_diverts_to_fund() {
        let m = NetworkId::Mainnet;
        let undeployed = DeploymentState::Undeployed;
        let unregistered = PrivacyReading::Settled {
            registration: PrivacyRegistration::Unregistered,
        };
        assert_eq!(
            entry_outcome(&routes(), m, undeployed, Some(false), unregistered, false),
            Outcome::Blocked(PrivacyBlocker::Fund)
        );
        for funded in [None, Some(true)] {
            assert_eq!(
                entry_outcome(&routes(), m, undeployed, funded, unregistered, false),
                Outcome::Blocked(PrivacyBlocker::Deploy)
            );
        }
        // The journey still waits for a pending read before naming either prerequisite.
        assert_eq!(
            entry_outcome(&routes(), m, undeployed, Some(false), LOADING, false),
            Outcome::Discovering
        );
        assert_eq!(
            entry_outcome(&routes(), m, undeployed, Some(false), LOADING, true),
            Outcome::Blocked(PrivacyBlocker::Fund)
        );
    }

    #[test]
    fn another_wallets_registration_is_a_final_answer_ahead_of_deployment() {
        let (m, other) = (NetworkId::Mainnet, PrivacyReading::OtherWallet);
        let (nets, r) = (networks(), routes());
        for deployment in [DeploymentState::Undeployed, DeploymentState::Unknown] {
            for after_read in [false, true] {
                assert_eq!(
                    entry_outcome(&r, m, deployment, Some(false), other, after_read),
                    Outcome::Blocked(PrivacyBlocker::OtherWallet)
                );
            }
            let tile = shield_tile(&nets, &r, m, deployment, Some(false), other);
            assert_eq!(tile, ShieldTile::OtherWallet);
            let line = private_line(&nets, &r, m, deployment, other, "0x1", None);
            assert_eq!(line, PrivateLine::OtherWallet);
            let detail = token_detail(&nets, &r, m, deployment, other, "0x1", None);
            assert_eq!(detail.summary, DetailSummary::OtherWallet);
            assert_eq!(detail.action, DetailAction::None);
        }
        assert_eq!(status(&r, m, other), PrivacyStatus::OtherWallet);
        assert_eq!(home_private_row(&r, m, other), HomePrivateRow::Retry);
        assert_eq!(
            receive_pool_notice(DeploymentState::Deployed, Some(true), other),
            PoolNotice::Hidden
        );
        // A network without a pool stays the network's answer.
        let s = NetworkId::Sepolia;
        let entry = entry_outcome(&r, s, DeploymentState::Deployed, None, other, true);
        assert_eq!(entry, Outcome::Blocked(PrivacyBlocker::Network));
    }
}
