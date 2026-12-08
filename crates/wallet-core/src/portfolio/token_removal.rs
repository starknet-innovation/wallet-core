//! Removing a tracked token (`withoutToken`, `settings/src/preferences-tokens.ts`, Sherlock audit
//! 134, issue 663): the record goes, with its hidden flag, and the removal is remembered in
//! `removedTokens` so the held-token scan never tracks the token again until it is added again
//! (`liftedRemoval`).

use super::model::{network_code, TokenConfig};
use super::tokens::{is_token_id, TokenPreferences};
use crate::js::felt::canonical_felt;
use crate::Error;
use crate::NetworkId;

/// Most removals remembered (`MAX_REMOVED_TOKENS`); the oldest is dropped beyond it.
const MAX_REMOVED_TOKENS: usize = 64;

/// `removedTokenKey`: one spelling per network and contract, whatever symbol the record carried.
fn removed_key(network: NetworkId, address: &str) -> String {
    let address = canonical_felt(address).unwrap_or_else(|| address.to_string());
    format!("{}:{address}", network_code(network))
}

impl TokenPreferences<'_> {
    /// `withoutToken`: removes one tracked token and its hidden flag, and remembers the removal.
    /// A built-in token (the network's own) is refused, since fee guards and onboarding read it.
    ///
    /// Departure: the id also leaves `dappTokenIds`, which the extension keeps. A site adding the
    /// token again would otherwise list its id twice, and a file listing an id twice is refused on
    /// load.
    pub fn remove(&mut self, token_id: String) -> Result<(), Error> {
        if !is_token_id(&token_id) {
            return Err(Error::invalid("Invalid token"));
        }
        let Some(token) = self.prefs.tokens.iter().find(|t| t.id == token_id) else {
            return Err(Error::invalid("Token not found"));
        };
        if self.is_built_in(token.network, &token.address) {
            return Err(Error::invalid("Built-in tokens can't be removed"));
        }
        let key = removed_key(token.network, &token.address);
        let prefs = &mut self.prefs;
        prefs.tokens.retain(|t| t.id != token_id);
        prefs.hidden.retain(|id| *id != token_id);
        prefs.dapp.retain(|id| *id != token_id);
        let removed = prefs.removed.get_or_insert_with(Vec::new);
        removed.retain(|k| *k != key);
        removed.push(key);
        let excess = removed.len().saturating_sub(MAX_REMOVED_TOKENS);
        removed.drain(..excess);
        Ok(())
    }

    /// `wasTokenRemoved`: whether the person removed `network`'s token at `address` and has not
    /// added it again.
    pub fn was_removed(&self, network: NetworkId, address: &str) -> bool {
        let key = removed_key(network, address);
        self.prefs
            .removed
            .as_ref()
            .is_some_and(|removed| removed.contains(&key))
    }

    /// `liftedRemoval`: a token stored again, by the person or a site, may be tracked from then
    /// on. A file without `removedTokens` gains none.
    pub(super) fn lift_removal(&mut self, token: &TokenConfig) {
        let key = removed_key(token.network, &token.address);
        if let Some(removed) = &mut self.prefs.removed {
            removed.retain(|k| *k != key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{testing, Catalogs};
    use crate::portfolio::tokens::with_token_id;
    use crate::portfolio::TEST_POLICY;

    #[test]
    fn a_removal_is_remembered_until_the_token_is_added_again() {
        let (networks, registry) = (testing::networks(), testing::registry());
        let catalogs = Catalogs {
            networks: &networks,
            registry: &registry,
        };
        let mut prefs = TokenPreferences::new(None, catalogs, TEST_POLICY);
        let token = with_token_id(NetworkId::Mainnet, "0x00ab", "ABC", "Abc", 18);
        let id = prefs
            .add_from_dapp(token.clone())
            .unwrap()
            .unwrap()
            .token
            .id;
        prefs.set_hidden(id.clone(), true).unwrap();
        prefs.remove(id.clone()).unwrap();
        assert!(prefs.was_removed(NetworkId::Mainnet, "0xAB"));
        assert!(!prefs.was_removed(NetworkId::Sepolia, "0xab"));
        assert!(!prefs.is_tracked(NetworkId::Mainnet, "0xab"));
        let doc = prefs.persisted().unwrap();
        assert!(doc.contains(r#""removedTokens":["SN_MAIN:0xab"]"#), "{doc}");
        assert!(!doc.contains("dappTokenIds") && !doc.contains(&id), "{doc}");
        prefs.add(token).unwrap();
        assert!(!prefs.was_removed(NetworkId::Mainnet, "0xab"));
        let builtin = prefs.tracked(NetworkId::Mainnet)[0].token.id.clone();
        assert!(prefs.remove(builtin).is_err());
        assert!(prefs.remove("nope".into()).is_err());
    }
}
