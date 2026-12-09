//! Tracking curated tokens the account already holds (`background/portfolio/held-tokens.ts`,
//! issue 663): a received USDC is tracked without the person finding "Find held tokens".
//!
//! When a probe is due ([`CuratedProbe`]), the host reads the balances of
//! [`TokenPreferences::discovery_candidates`] (`untrackedCuratedTokens`) with
//! `token_meta::balance_requests` and `discovery_judge`, then passes the held addresses to
//! [`TokenPreferences::track_held`] and saves the preferences. Departure: the extension adds the
//! candidates to the tracked tokens' own read, with each token's failure isolated; the core's
//! balance judge fails a whole read on one token, so the candidates get a read of their own and
//! one bad candidate cannot fail Home's balances.
//!
//! A private balance read covers [`private_read_tokens`] (the tracked tokens, then the
//! candidates); after it, [`privately_held`] picks the candidates it found and the host passes
//! them to [`TokenPreferences::track_held`] (`trackPrivatelyHeldTokens`, audit A11c).

use super::model::TokenConfig;
use super::registry::{is_token_config, token_spam_reasons};
use super::tokens::TokenPreferences;
use crate::js::big::parse_bigint;
use crate::js::felt::same_felt;
use crate::NetworkId;

impl TokenPreferences<'_> {
    /// `trackHeldCuratedTokens`: tracks, as the person's own add, each curated untracked token in
    /// `held` (addresses with a non-zero balance, in any spelling) unless the person removed it or
    /// its record fails the Add's grammar or the spam heuristics. Returns the tokens tracked, in
    /// curated order. Best effort: a token the store refuses (the added-token cap) is skipped.
    /// A token the person hid is tracked already, so it is never a candidate and stays hidden.
    pub fn track_held(&mut self, network: NetworkId, held: &[String]) -> Vec<TokenConfig> {
        let mut added = Vec::new();
        for curated in self.discovery_candidates(network) {
            if !held
                .iter()
                .any(|address| same_felt(address, &curated.address))
                || self.was_removed(network, &curated.address)
                || !is_token_config(&curated)
                || !token_spam_reasons(self.catalogs.registry, curated.clone()).is_empty()
            {
                continue;
            }
            if self.add(curated.clone()).is_ok() {
                added.push(curated);
            }
        }
        added
    }
}

/// `privateReadTokens`: the tokens a private balance read asks for, the tracked ones then the
/// curated untracked ones (`discovery_candidates`), the curated cut at `limit` (the read's token
/// bound) so a full tracked list is never refused for them. The tracked are never cut.
pub fn private_read_tokens(
    tracked: &[TokenConfig],
    curated: &[TokenConfig],
    limit: usize,
) -> Vec<TokenConfig> {
    let room = limit.saturating_sub(tracked.len());
    tracked
        .iter()
        .chain(curated.iter().take(room))
        .cloned()
        .collect()
}

/// `trackPrivatelyHeldTokens`' filter: the `(token, balance)` entries a private read found
/// whose balance (`BigInt` text) is above zero and whose token is one of `curated`, as addresses
/// for [`TokenPreferences::track_held`]. `None` for a balance `BigInt` refuses, where the
/// extension throws.
pub fn privately_held<'a>(
    curated: &[TokenConfig],
    discovered: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Option<Vec<String>> {
    let mut held = Vec::new();
    for (token, balance) in discovered {
        let balance = parse_bigint(balance)?;
        if !balance.negative
            && !balance.magnitude.is_zero()
            && curated.iter().any(|c| same_felt(&c.address, token))
        {
            held.push(token.to_string());
        }
    }
    Some(held)
}

/// How often the curated tokens are read (`curatedProbe`'s constants; Bramble's are
/// `bramble-core`'s `HELD_TOKEN_PROBE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeLimits {
    /// Longest a scope goes between probes while balances keep refreshing (`PROBE_INTERVAL_MS`).
    pub interval_ms: u64,
    /// A forced refresh probes again only after this long (`FORCED_PROBE_MIN_MS`).
    pub forced_min_ms: u64,
    /// Most scopes remembered; the least recently probed is dropped (`MAX_PROBE_SCOPES`).
    pub max_scopes: usize,
}

/// `curatedProbe`: when a balance read for a scope also reads the curated tokens. A scope names
/// the unlock session, network and account (the host's choice), so the first read after an
/// unlock or a switch always probes; then one runs every `interval_ms`, or on the person's
/// refresh at most every `forced_min_ms`. Kept in memory, as the extension keeps it.
#[derive(Debug, Clone)]
pub struct CuratedProbe {
    limits: ProbeLimits,
    /// Last probe per scope, least recent first.
    last: Vec<(String, u64)>,
}

impl CuratedProbe {
    pub fn new(limits: ProbeLimits) -> Self {
        Self {
            limits,
            last: Vec::new(),
        }
    }

    /// Whether the read for `scope` at `now_ms` (the host's monotonic clock) should include the
    /// curated tokens. A clock that went backwards is not due.
    pub fn due(&self, scope: &str, now_ms: u64, forced: bool) -> bool {
        let Some((_, last)) = self.last.iter().find(|(s, _)| s == scope) else {
            return true;
        };
        let since = now_ms.checked_sub(*last);
        since.is_some_and(|since| {
            since >= self.limits.interval_ms || (forced && since >= self.limits.forced_min_ms)
        })
    }

    /// Records a probe that completed; a failed read records none, so the next one probes.
    pub fn ran(&mut self, scope: &str, now_ms: u64) {
        self.last.retain(|(s, _)| s != scope);
        self.last.push((scope.to_string(), now_ms));
        let excess = self.last.len().saturating_sub(self.limits.max_scopes);
        self.last.drain(..excess);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{testing, Catalogs};
    use crate::portfolio::TEST_POLICY;

    #[test]
    fn a_held_curated_token_is_tracked_once_unless_removed() {
        let (networks, registry) = (testing::networks(), testing::registry());
        let catalogs = Catalogs {
            networks: &networks,
            registry: &registry,
        };
        let mut prefs = TokenPreferences::new(None, catalogs, TEST_POLICY);
        let held =
            ["0x33068F6539F8E6E6B131E6B2B814E6C34A5224BC66947C47DAB9DFEE93B35FB".to_string()];
        let added = prefs.track_held(NetworkId::Mainnet, &held);
        assert_eq!(added.len(), 1);
        assert!(prefs.is_tracked(NetworkId::Mainnet, testing::USDC));
        assert!(prefs.track_held(NetworkId::Mainnet, &held).is_empty());
        prefs.remove(added[0].id.clone()).unwrap();
        assert!(prefs.track_held(NetworkId::Mainnet, &held).is_empty());
    }

    #[test]
    fn a_probe_is_due_per_scope_and_forgets_the_oldest() {
        let limits = ProbeLimits {
            interval_ms: 10,
            forced_min_ms: 2,
            max_scopes: 2,
        };
        let mut probe = CuratedProbe::new(limits);
        assert!(probe.due("a", 0, false));
        probe.ran("a", 0);
        assert!(!probe.due("a", 9, false) && probe.due("a", 10, false));
        assert!(!probe.due("a", 1, true) && probe.due("a", 2, true));
        probe.ran("b", 0);
        probe.ran("c", 0);
        assert!(probe.due("a", 1, false), "a was dropped");
        assert!(!probe.due("b", 1, false));
    }
}
