//! Reply handling for `PrivacyReadPlan` (Bramble's `mobile/docs/privacy.md` §3, "Retries and
//! budgets"):
//!
//! - discovery replies are judged against the 60 s budget of the current attempt first, then a
//!   non-2xx is retried only when its body matches the extension's pattern (`attempt × 1 s`),
//!   restarting note discovery from page one;
//! - a later discovery page must echo the `block_ref` pinned from the first (deviation 2) and the
//!   read stops after `MAX_DISCOVERY_PAGES` (deviation 3);
//! - the pool fee is retried on `-32005` or matching text;
//! - the pool's key for the account is retried when unreadable (`unchecked`, the service
//!   blocker); another wallet's key ends the read `OtherWallet` before any key-bearing body.

use std::collections::BTreeSet;

use super::bodies::{self, INCOMING_PATH, PREFLIGHT_PATH};
use super::config::Limits;
use super::judge::{self, FeeAnswer};
use super::notes::cursor_complete;
use super::plan::{PrivacyHost, PrivacyReadPlan, Read, Stage, MAX_DISCOVERY_PAGES};
use super::types::{
    DisclosedBalance, PrivacyFailure, PrivacyPurpose, PrivacyRegistration, PrivacyState,
    PrivacyStep, PrivateBalance,
};
use crate::accounts::advisory::foreign_registration;
use crate::catalog::TokenInfo;
use crate::send::judge::{answer, call_felts, chain, ChainAnswer};
use crate::send::plan_probe::{selector, GET_PUBLIC_KEY};
use crate::send::rpc_bodies;
use crate::send::u256::U256;
use crate::{felt, stark_public_key, Felt, SecretFelt};

/// The extension's `readRequestedTokens`, then the `balancesFrom` length cap.
///
/// `None` when `tokens` is longer than `limits.tokens` or `limits.balances`, an address is zero
/// or not a canonical non-zero felt (the same rule the catalog loader uses, so a bad entry is
/// refused rather than dropped), or an address repeats. The set is the numeric key `finish`
/// reads back for each token.
pub fn requested_token_keys(tokens: &[TokenInfo], limits: &Limits) -> Option<BTreeSet<U256>> {
    if tokens.len() > limits.tokens || tokens.len() > limits.balances {
        return None;
    }
    let mut keys = BTreeSet::new();
    for token in tokens {
        let key = token_key(&felt::parse_non_zero(&token.address)?)?;
        if !keys.insert(key) {
            return None;
        }
    }
    Some(keys)
}

/// The numeric key a token's totals are read under: its canonical address as a JavaScript
/// `BigInt`.
pub(super) fn token_key(address: &Felt) -> Option<U256> {
    super::json::js_bigint(&super::json::Ordered::Str(felt::canonical(address)))
}

pub(crate) fn purpose(read: Read) -> PrivacyPurpose {
    match read {
        Read::Chain => PrivacyPurpose::ChainId,
        Read::PoolKey => PrivacyPurpose::PoolKey,
        Read::Preflight => PrivacyPurpose::PreflightCheck,
        Read::Discovery => PrivacyPurpose::IncomingState,
        Read::PoolFee => PrivacyPurpose::PoolFee,
    }
}

/// The pool's `get_public_key(address)` for the plan's account, as the recovery advisory and the
/// private actions read it.
pub(crate) fn pool_key_request(plan: &PrivacyReadPlan, id: u64) -> String {
    rpc_bodies::call(
        id,
        &plan.route.pool,
        &selector(GET_PUBLIC_KEY),
        &[plan.address],
    )
}

impl PrivacyReadPlan {
    /// `strk20RegistrationBlock`: zero is clear, this wallet's key is clear, another wallet's is
    /// the final `OtherWallet`. An unreadable key, or an own key that cannot be derived, is
    /// `unchecked`: retried, then `RegistrationUnchecked`. The viewing key lives only for the
    /// comparison; only its public x-coordinate is kept.
    fn on_pool_key(
        &mut self,
        host: &dyn PrivacyHost,
        id: u64,
        body: &str,
        now_ms: u64,
    ) -> PrivacyStep {
        let registered = match call_felts(answer(body, id)).as_deref() {
            Ok([registered]) => *registered,
            _ => return self.retry_or(Read::PoolKey, PrivacyFailure::RegistrationUnchecked),
        };
        self.check_registration(host, registered, now_ms)
    }

    /// Compares a read (or remembered) pool key with this wallet's own; only a match is
    /// remembered, so another wallet's key is read and refused afresh every time.
    pub(crate) fn check_registration(
        &mut self,
        host: &dyn PrivacyHost,
        registered: Felt,
        now_ms: u64,
    ) -> PrivacyStep {
        if registered != Felt::ZERO {
            let Some(key) = self.viewing_key(host) else {
                return self.fail(PrivacyFailure::Locked);
            };
            let own = stark_public_key(&key)
                .ok()
                .and_then(|own| felt::parse(&own));
            drop(key);
            match own {
                Some(own) if foreign_registration(&registered, &own) => {
                    return self.fail(PrivacyFailure::OtherWallet)
                }
                Some(_) => {
                    let pool = felt::canonical(&self.route.pool);
                    host.remember_pool_key(&self.chain_id, &pool, &self.address, registered);
                }
                None => return self.retry_or(Read::PoolKey, PrivacyFailure::RegistrationUnchecked),
            }
        }
        self.begin(host, Read::Preflight, now_ms)
    }

    pub(crate) fn remembered_pool_key(&self, host: &dyn PrivacyHost) -> Option<Felt> {
        let pool = felt::canonical(&self.route.pool);
        host.remembered_pool_key(&self.chain_id, &pool, &self.address)
    }

    /// Asks the wallet for the key, scoped to this plan's chain and pool; `None` once locked.
    fn viewing_key(&self, host: &dyn PrivacyHost) -> Option<SecretFelt> {
        let pool = felt::canonical(&self.route.pool);
        host.viewing_key(&self.chain_id, &pool)
    }

    fn post(&mut self, read: Read, path: &str, body: zeroize::Zeroizing<Vec<u8>>) -> PrivacyStep {
        let id = self.next_id();
        self.stage = Stage::Awaiting { id, read };
        PrivacyStep::Post {
            id,
            url: format!("{}{path}", self.route.discovery_url),
            // Moved, not copied: the step owns the one zeroizing buffer.
            body,
            purpose: purpose(read),
        }
    }

    pub(crate) fn post_preflight(&mut self, host: &dyn PrivacyHost) -> PrivacyStep {
        let Some(token) = self
            .tokens
            .first()
            .and_then(|t| felt::parse_non_zero(&t.address))
        else {
            return self.fail(PrivacyFailure::NotConfigured);
        };
        let Some(key) = self.viewing_key(host) else {
            return self.fail(PrivacyFailure::Locked);
        };
        let body = bodies::preflight(&self.route.pool, &self.address, &key, &token);
        self.post(Read::Preflight, PREFLIGHT_PATH, body)
    }

    pub(crate) fn post_incoming(&mut self, host: &dyn PrivacyHost) -> PrivacyStep {
        let Some(key) = self.viewing_key(host) else {
            return self.fail(PrivacyFailure::Locked);
        };
        let (cursor, block) = match (&self.discovery.cursor, &self.discovery.block) {
            (Some(cursor), Some(block)) => (Some(cursor), Some(block)),
            _ => (None, None),
        };
        let body = bodies::incoming(&self.route.pool, &self.address, &key, cursor, block);
        self.post(Read::Discovery, INCOMING_PATH, body)
    }

    fn over_budget(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.attempt_started_ms) >= self.limits.discovery_budget_ms
    }

    pub(crate) fn on_http(
        &mut self,
        host: &dyn PrivacyHost,
        read: Read,
        status: u16,
        body: &[u8],
        now_ms: u64,
    ) -> PrivacyStep {
        if self.over_budget(now_ms) {
            return self.fail(PrivacyFailure::BudgetExceeded);
        }
        if !(200..300).contains(&status) {
            let text = String::from_utf8_lossy(&body[..body.len().min(judge::MAX_RESPONSE_BYTES)]);
            if judge::matches_retry(&text) {
                return self.retry_or(read, PrivacyFailure::RateLimited);
            }
            return self.fail(if status == 409 {
                PrivacyFailure::Reorg
            } else {
                PrivacyFailure::ServiceUnavailable
            });
        }
        let Some(reply) = judge::parse_body(body) else {
            return self.fail(PrivacyFailure::InvalidResponse);
        };
        match read {
            Read::Preflight => match judge::preflight_registered(&reply) {
                Some(true) => {
                    self.registered = true;
                    self.begin(host, Read::Discovery, now_ms)
                }
                Some(false) if self.disclosure.is_some() => {
                    self.fail(PrivacyFailure::NotConfigured)
                }
                Some(false) => self.begin(host, Read::PoolFee, now_ms),
                None => self.fail(PrivacyFailure::InvalidResponse),
            },
            _ => self.on_page(host, reply, now_ms),
        }
    }

    fn on_page(
        &mut self,
        host: &dyn PrivacyHost,
        reply: super::json::Ordered,
        now_ms: u64,
    ) -> PrivacyStep {
        let Some(block) = judge::block_ref(&reply) else {
            return self.fail(PrivacyFailure::InvalidResponse);
        };
        // Pinned from the first page; every later page must answer from the same block.
        if self
            .discovery
            .block
            .as_ref()
            .is_some_and(|pinned| *pinned != block)
        {
            return self.fail(PrivacyFailure::InvalidResponse);
        }
        let Some(requested) = self.requested.as_ref() else {
            return self.fail(PrivacyFailure::NotConfigured);
        };
        let totals = &mut self.discovery.totals;
        let folded = if self.disclosure.as_ref().is_some_and(Vec::is_empty) {
            totals.fold_selected(&reply, &self.limits, None)
        } else {
            totals.fold_page(&reply, &self.limits, requested)
        };
        if folded.is_none() {
            return self.fail(PrivacyFailure::InvalidResponse);
        }
        let Some(cursor) = reply.get("cursor").cloned() else {
            return self.fail(PrivacyFailure::InvalidResponse);
        };
        let Some(complete) = cursor_complete(&cursor) else {
            return self.fail(PrivacyFailure::InvalidResponse);
        };
        self.discovery.pages += 1;
        self.discovery.block = Some(block);
        if complete {
            if self.disclosure.is_some() {
                return self.finish_disclosure();
            }
            return self.begin(host, Read::PoolFee, now_ms);
        }
        if self.discovery.pages >= MAX_DISCOVERY_PAGES {
            return self.fail(PrivacyFailure::InvalidResponse);
        }
        self.discovery.cursor = Some(cursor);
        self.post_incoming(host)
    }

    pub(crate) fn on_rpc(
        &mut self,
        host: &dyn PrivacyHost,
        read: Read,
        id: u64,
        body: &str,
        now_ms: u64,
    ) -> PrivacyStep {
        match read {
            Read::Chain => match chain(answer(body, id), self.network) {
                ChainAnswer::Match => self.begin(host, Read::PoolKey, now_ms),
                ChainAnswer::Mismatch => self.fail(PrivacyFailure::WrongChain),
                ChainAnswer::Unreadable => self.fail(PrivacyFailure::RpcUnavailable),
            },
            Read::PoolKey => self.on_pool_key(host, id, body, now_ms),
            _ => match judge::pool_fee(body, id, self.limits.max_pool_fee) {
                FeeAnswer::Fee(fee) => self.finish(fee),
                FeeAnswer::Retryable => {
                    self.retry_or(Read::PoolFee, PrivacyFailure::PoolReadFailed)
                }
                FeeAnswer::Failed => self.fail(PrivacyFailure::PoolReadFailed),
            },
        }
    }

    pub(crate) fn on_transport_failure(&mut self, read: Read, now_ms: u64) -> PrivacyStep {
        match read {
            Read::Chain => self.fail(PrivacyFailure::RpcUnavailable),
            Read::PoolKey => self.retry_or(Read::PoolKey, PrivacyFailure::RegistrationUnchecked),
            Read::PoolFee => self.fail(PrivacyFailure::PoolReadFailed),
            Read::Preflight | Read::Discovery if self.over_budget(now_ms) => {
                self.fail(PrivacyFailure::BudgetExceeded)
            }
            Read::Preflight | Read::Discovery => self.fail(PrivacyFailure::ServiceUnavailable),
        }
    }

    /// Each requested token's private total in the plan's order; `None` for a bad address.
    fn private_balances(&self) -> Option<Vec<PrivateBalance>> {
        let mut balances = Vec::with_capacity(self.tokens.len());
        for token in &self.tokens {
            let address = felt::parse_non_zero(&token.address)?;
            let total = token_key(&address)
                .map(|k| self.discovery.totals.total(&k))
                .unwrap_or_default();
            let balance = total.to_decimal();
            let formatted = super::home::format_full(&balance, token.decimals);
            balances.push(PrivateBalance {
                token_address: token.address.clone(),
                symbol: token.symbol.clone(),
                decimals: token.decimals,
                balance,
                formatted,
            });
        }
        Some(balances)
    }

    fn finish_disclosure(&mut self) -> PrivacyStep {
        let Some(requested) = &self.disclosure else {
            return self.fail(PrivacyFailure::NotConfigured);
        };
        let balances = if requested.is_empty() {
            self.discovery
                .totals
                .tokens()
                .map(|key| DisclosedBalance {
                    token: key.to_hex(),
                    balance: self.discovery.totals.total(&key).to_hex(),
                })
                .collect()
        } else {
            let balances = requested
                .iter()
                .map(|token| {
                    let key = token_key(&felt::parse_non_zero(token)?)?;
                    Some(DisclosedBalance {
                        token: token.clone(),
                        balance: self.discovery.totals.total(&key).to_hex(),
                    })
                })
                .collect::<Option<Vec<_>>>();
            let Some(balances) = balances else {
                return self.fail(PrivacyFailure::NotConfigured);
            };
            balances
        };
        PrivacyStep::Disclosed { balances }
    }

    fn finish(&mut self, fee: u128) -> PrivacyStep {
        let balances = if self.registered {
            let Some(balances) = self.private_balances() else {
                return self.fail(PrivacyFailure::NotConfigured);
            };
            balances
        } else {
            Vec::new()
        };
        self.stage = Stage::Closed;
        PrivacyStep::Finished {
            state: PrivacyState {
                network: self.network,
                account_id: self.account_id.clone(),
                registration: if self.registered {
                    PrivacyRegistration::Registered
                } else {
                    PrivacyRegistration::Unregistered
                },
                balances,
                pool_fee_fri: format!("{fee:#x}"),
                pool_address: self.route.pool_address.clone(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::super::bodies::BlockRef;
    use super::super::config::Limits;
    use super::super::plan::MAX_DISCOVERY_PAGES;
    use super::*;
    use crate::catalog::TokenInfo;
    use crate::send::u256::U256;

    fn token(address: &str) -> TokenInfo {
        TokenInfo {
            address: address.to_owned(),
            decimals: 18,
            name: "Token".into(),
            symbol: "T".into(),
        }
    }

    fn limits(tokens: usize, balances: usize) -> Limits {
        Limits {
            tokens,
            balances,
            ..super::super::config::testing::limits()
        }
    }

    #[test]
    fn purposes_are_stable() {
        assert_eq!(purpose(Read::Discovery), PrivacyPurpose::IncomingState);
        assert_eq!(MAX_DISCOVERY_PAGES, 256);
        // The block type is shared with the body writer, so the echo is the value first seen.
        assert_ne!(BlockRef::Number(1), BlockRef::Text("1".into()));
    }

    #[test]
    fn a_requested_token_list_the_extension_rejects_is_refused() {
        let wide = limits(64, 64);
        let accepted = requested_token_keys(&[token("0x1"), token("0xa")], &wide).unwrap();
        assert_eq!(
            accepted,
            BTreeSet::from([U256::from_u128(1), U256::from_u128(10)])
        );
        // Length is the list's, against both caps: `readRequestedTokens` uses `tokens`,
        // `balancesFrom` uses `balances`.
        let three = [token("0x1"), token("0x2"), token("0x3")];
        assert!(requested_token_keys(&three, &limits(2, 64)).is_none());
        assert!(requested_token_keys(&three, &limits(64, 2)).is_none());
        assert!(requested_token_keys(&[token("0x0")], &wide).is_none());
        assert!(requested_token_keys(&[token("not-a-token")], &wide).is_none());
        // Non-canonical spelling used to be dropped and the read continued until `finish`.
        assert!(requested_token_keys(&[token("0x1"), token("0x01")], &wide).is_none());
        assert!(requested_token_keys(&[token("0x1"), token("0x1")], &wide).is_none());
    }
}
