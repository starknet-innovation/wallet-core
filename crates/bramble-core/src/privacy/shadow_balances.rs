//! The Shadow accounts view's balance read (the extension's `readShadowAccounts` in
//! `strk20-shadow-reads.ts`, behind `wallet.strk20ShadowAccountBalances`), as a sans-IO machine:
//! the core builds every body and judges every reply, the host only moves bytes to the account's
//! network RPC endpoint.
//!
//! Order, as the extension runs it: one `get_shadow_accounts` per nonce window (the scope's
//! recorded nonces plus the first `SCAN_NONCES`, windows `shadow_reads::nonce_windows`), each a
//! fresh provider's call (JSON-RPC id 1); then, for every listed shadow account in turn, the
//! tracked tokens' `balanceOf` in batches of `BALANCE_READ_CONCURRENCY` sent together
//! (`getTokenBalances`' `Promise.all`, ids 1.. per account). One failing token fails the read; a
//! token sharing another's address is listed under its own id with the first one's balance.
//!
//! Privacy: the first call sends the scope's partial commitment, and the balance reads name each
//! shadow address, so the node can link them. The read runs only when the person asks. The
//! viewing key is used once, by the caller, to compute the partial commitment; nothing here holds
//! it.

use serde_json::Value;
use wallet_core::js::felt::{same_felt, uint256_felts};
use wallet_core::js::json::JsValue;
use wallet_core::privacy::shadow_reads::{
    get_shadow_accounts_body, judge_shadow_accounts, nonce_windows, ShadowAccountInfo,
    ShadowReadRefusal,
};
use wallet_core::rpc::{self, Request, Response};
use wallet_core::send::calls::format_token_amount;
use wallet_core::send::judge::{answer, Answer};
use wallet_core::send::maturity::SERVICE_UNAVAILABLE;
use wallet_core::send::u256::U256;
use wallet_core::Felt;

use crate::felt;
use crate::portfolio::model::TokenConfig;
use crate::strk20::{listable_shadow_nonce, SHADOW_SCAN_LIMITS};
use crate::vault_wire::ShadowScope;

/// `SHADOW_ACCOUNT_ANONYMIZER_CHANGED`.
pub(crate) const ANONYMIZER_CHANGED: &str = "shadow account anonymizer changed";
/// `SHADOW_ACCOUNT_SCOPE_NOT_RECORDED`.
pub(crate) const SCOPE_NOT_RECORDED: &str = "shadow account scope not recorded";
/// The balance route's fallback for any failure without a reviewed message of its own.
pub(crate) const BALANCES_UNAVAILABLE: &str = "Shadow account balances unavailable";
/// The balance route's malformed-request answer (an origin or label it refuses).
pub(crate) const INVALID_REQUEST: &str = "Invalid shadow account balance request";
/// `parseUint256Response`'s refusal.
const INVALID_BALANCE: &str = "Invalid token balance response";

/// `SHADOW_SCAN_NONCES`: nonces every scope is read at, recorded or not (a site may fund one
/// before it is recorded).
const SCAN_NONCES: u64 = 16;
/// `BALANCE_READ_CONCURRENCY`.
const BALANCE_READ_CONCURRENCY: usize = 4;
/// `MAX_SERVICE_ATTEMPTS`: a throttled `get_shadow_accounts` is sent at most this many times.
const MAX_ATTEMPTS: u32 = 3;
/// Every `get_shadow_accounts` goes out from a fresh provider, as the SDK's first request.
const WINDOW_ID: u64 = 1;

/// One tracked token a shadow account holds (`ShadowAccountBalance`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Strk20ShadowAccountBalance {
    pub token_id: String,
    pub symbol: String,
    /// Base units, `0x` hex.
    pub balance: String,
    /// `formatTokenAmount`, full precision.
    pub formatted: String,
}

/// One listed shadow account (`ShadowAccountEntry`): recorded, deployed, or holding a tracked
/// token.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Strk20ShadowAccountEntry {
    /// Canonical `0x` hex.
    pub nonce: String,
    /// Canonical `0x` hex, as the anonymizer reported it.
    pub address: String,
    pub deployed: bool,
    pub recorded: bool,
    /// The non-zero tracked balances, in tracked-token order.
    pub balances: Vec<Strk20ShadowAccountBalance>,
}

/// The view's answer: the listed accounts, and the recorded nonces no view window can include
/// (at or past `2^64 - 1`), as recorded.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Strk20ShadowBalances {
    pub accounts: Vec<Strk20ShadowAccountEntry>,
    pub unlisted: Vec<String>,
}

/// What the host does next for a shadow balance read.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Strk20ShadowBalanceStep {
    /// Wait `delay_ms` (a throttled read's pause; usually 0), then POST every request to the
    /// account's network RPC endpoint at once and pass all the replies to `answer`. A failed
    /// POST is answered with an empty body (or left out).
    Read {
        requests: Vec<crate::rpc_request::RpcRequest>,
        delay_ms: u64,
    },
    /// Terminal.
    Done { balances: Strk20ShadowBalances },
    /// Terminal. The extension's error text, for the friendly-error copy.
    Failed { error: String },
}

/// The recorded scope a read targets, found as the extension finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShadowTarget {
    /// The nonces sent to the anonymizer (every one listable).
    pub wanted: Vec<Felt>,
    pub recorded: Vec<Felt>,
    pub unlisted: Vec<String>,
}

/// The record of `origin` and `label` under `configured` among the account's scopes on its chain
/// and pool (`isShadowScopeUnder`; one recorded only under another anonymizer is
/// `ANONYMIZER_CHANGED`), and the nonces to read: the recorded ones plus the first
/// `SCAN_NONCES`, or exactly `nonces` (a sweep's), each recorded or in the scan window.
pub(crate) fn shadow_target(
    records: &[ShadowScope],
    origin: &str,
    label: &str,
    configured: Option<&Felt>,
    nonces: Option<&[Felt]>,
) -> Result<ShadowTarget, &'static str> {
    let named = |record: &&ShadowScope| record.origin == origin && record.label == label;
    let scope = records
        .iter()
        .filter(named)
        .find(|record| configured.is_some_and(|c| felt::parse(&record.anonymizer) == Some(*c)));
    let Some(scope) = scope else {
        return Err(if records.iter().any(|r| named(&r)) {
            ANONYMIZER_CHANGED
        } else {
            SCOPE_NOT_RECORDED
        });
    };
    let recorded: Vec<Felt> = scope.nonces.iter().filter_map(|n| felt::parse(n)).collect();
    let wanted = match nonces {
        Some(nonces) => {
            let scan = Felt::from(SCAN_NONCES);
            if nonces.iter().any(|n| !recorded.contains(n) && *n >= scan) {
                return Err(SCOPE_NOT_RECORDED);
            }
            nonces.to_vec()
        }
        None => recorded
            .iter()
            .copied()
            .chain((0..SCAN_NONCES).map(Felt::from))
            .collect(),
    };
    Ok(ShadowTarget {
        wanted: wanted
            .into_iter()
            .filter(|n| listable_shadow_nonce(*n))
            .collect(),
        unlisted: scope
            .nonces
            .iter()
            .filter(|n| felt::parse(n).is_some_and(|n| !listable_shadow_nonce(n)))
            .cloned()
            .collect(),
        recorded,
    })
}

enum Phase {
    Windows { next: usize, attempt: u32 },
    Balances { info: usize, from: usize },
    Over,
}

/// One read, from the first window to the view. Feed it every reply of the step it gave.
pub(crate) struct ShadowBalanceRead {
    anonymizer: Felt,
    partial: Felt,
    windows: Vec<(u64, u64)>,
    tokens: Vec<TokenConfig>,
    target: ShadowTarget,
    infos: Vec<ShadowAccountInfo>,
    /// The current account's balances so far, in token order.
    read: Vec<U256>,
    accounts: Vec<Strk20ShadowAccountEntry>,
    phase: Phase,
}

impl ShadowBalanceRead {
    /// A read of `target` under `anonymizer` with the scope's `partial` commitment, over the
    /// network's tracked `tokens` in stored order.
    pub(crate) fn new(
        anonymizer: Felt,
        partial: Felt,
        target: ShadowTarget,
        tokens: Vec<TokenConfig>,
    ) -> Result<Self, &'static str> {
        // `wanted` holds listable nonces only, so this cannot refuse.
        let windows =
            nonce_windows(&target.wanted, &SHADOW_SCAN_LIMITS).map_err(|_| BALANCES_UNAVAILABLE)?;
        Ok(Self {
            anonymizer,
            partial,
            windows,
            tokens,
            target,
            infos: Vec::new(),
            read: Vec::new(),
            accounts: Vec::new(),
            phase: Phase::Windows {
                next: 0,
                attempt: 1,
            },
        })
    }

    /// The first step.
    pub(crate) fn start(&mut self) -> Strk20ShadowBalanceStep {
        self.next(0)
    }

    /// Judges the replies to the last `Read` and returns the next step.
    pub(crate) fn answer(&mut self, responses: &[Response]) -> Strk20ShadowBalanceStep {
        let body = |id: u64| {
            responses
                .iter()
                .find(|r| r.id == id)
                .map_or("", |r| r.body.as_str())
        };
        match std::mem::replace(&mut self.phase, Phase::Over) {
            Phase::Windows { next, attempt } => {
                let Some(window) = self.windows.get(next).copied() else {
                    return self.fail(BALANCES_UNAVAILABLE);
                };
                let reply = body(WINDOW_ID);
                if attempt < MAX_ATTEMPTS && throttled(reply) {
                    self.phase = Phase::Windows {
                        next,
                        attempt: attempt + 1,
                    };
                    return self.next(u64::from(attempt) * 1_000);
                }
                match judge_shadow_accounts(reply, WINDOW_ID, window) {
                    Ok(infos) => {
                        self.infos.extend(infos);
                        self.phase = Phase::Windows {
                            next: next + 1,
                            attempt: 1,
                        };
                        self.next(0)
                    }
                    Err(refusal) => self.fail(&unlisted_text(refusal)),
                }
            }
            Phase::Balances { info, from } => {
                let to = (from + BALANCE_READ_CONCURRENCY).min(self.tokens.len());
                for index in from..to {
                    match balance(body(index as u64 + 1), index as u64 + 1) {
                        Ok(value) => self.read.push(value),
                        Err(error) => return self.fail(error),
                    }
                }
                self.phase = Phase::Balances { info, from: to };
                self.next(0)
            }
            Phase::Over => self.fail(BALANCES_UNAVAILABLE),
        }
    }

    fn fail(&mut self, error: &str) -> Strk20ShadowBalanceStep {
        self.phase = Phase::Over;
        Strk20ShadowBalanceStep::Failed {
            error: error.into(),
        }
    }

    /// The requests of the current phase, moving on past every phase with none.
    fn next(&mut self, delay_ms: u64) -> Strk20ShadowBalanceStep {
        loop {
            match self.phase {
                Phase::Windows { next, .. } => match self.windows.get(next) {
                    Some(window) => {
                        let body = get_shadow_accounts_body(
                            WINDOW_ID,
                            &self.anonymizer,
                            &self.partial,
                            *window,
                        );
                        return Strk20ShadowBalanceStep::Read {
                            requests: vec![Request::new(WINDOW_ID, body)],
                            delay_ms,
                        };
                    }
                    None => self.phase = Phase::Balances { info: 0, from: 0 },
                },
                Phase::Balances { info, from } => {
                    let Some(account) = self.infos.get(info).copied() else {
                        self.phase = Phase::Over;
                        return Strk20ShadowBalanceStep::Done {
                            balances: Strk20ShadowBalances {
                                accounts: std::mem::take(&mut self.accounts),
                                unlisted: self.target.unlisted.clone(),
                            },
                        };
                    };
                    if from >= self.tokens.len() {
                        self.list(&account);
                        self.phase = Phase::Balances {
                            info: info + 1,
                            from: 0,
                        };
                        continue;
                    }
                    let address = felt::canonical(&account.address);
                    let to = (from + BALANCE_READ_CONCURRENCY).min(self.tokens.len());
                    let requests = (from..to)
                        .map(|index| {
                            let id = index as u64 + 1;
                            rpc::balance_of_request(id, &self.tokens[index].address, &address)
                                .map(|body| Request::new(id, body))
                        })
                        .collect::<Result<Vec<_>, _>>();
                    return match requests {
                        Ok(requests) => Strk20ShadowBalanceStep::Read {
                            requests,
                            delay_ms: 0,
                        },
                        Err(_) => self.fail(BALANCES_UNAVAILABLE),
                    };
                }
                Phase::Over => return self.fail(BALANCES_UNAVAILABLE),
            }
        }
    }

    /// Lists `account` when it is recorded, deployed, or holds a tracked token.
    fn list(&mut self, account: &ShadowAccountInfo) {
        let read = std::mem::take(&mut self.read);
        let balances: Vec<_> = self
            .tokens
            .iter()
            .filter_map(|token| {
                // `balances.find(sameFelt(...))`: a shared address reads as its first token.
                let first = self
                    .tokens
                    .iter()
                    .position(|t| same_felt(&t.address, &token.address))?;
                let raw = *read.get(first)?;
                (raw != U256::default()).then(|| Strk20ShadowAccountBalance {
                    token_id: token.id.clone(),
                    symbol: token.symbol.clone(),
                    balance: raw.to_hex(),
                    formatted: format_token_amount(&raw, token.decimals),
                })
            })
            .collect();
        let recorded = self.target.recorded.contains(&Felt::from(account.nonce));
        if recorded || account.deployed || !balances.is_empty() {
            self.accounts.push(Strk20ShadowAccountEntry {
                nonce: format!("{:#x}", account.nonce),
                address: felt::canonical(&account.address),
                deployed: account.deployed,
                recorded,
                balances,
            });
        }
    }
}

/// `could not list shadow accounts (...)` under the service's marker, per refusal.
fn unlisted_text(refusal: ShadowReadRefusal) -> String {
    let reason = match refusal {
        ShadowReadRefusal::Unavailable => "the node did not answer get_shadow_accounts",
        ShadowReadRefusal::Shape => "the anonymizer returned an unexpected result shape",
        ShadowReadRefusal::Malformed => "the anonymizer returned a malformed entry",
        ShadowReadRefusal::NonceOutOfRange => "a nonce is outside the anonymizer's range",
    };
    format!("{SERVICE_UNAVAILABLE}: could not list shadow accounts ({reason})")
}

/// `isRetryableStrk20ServiceError` over a node's answer: code -32005, or a rate-limit message.
fn throttled(body: &str) -> bool {
    matches!(answer(body, WINDOW_ID), Some(Answer::Error { code, text, .. })
        if code == Some(-32_005)
            || ["rate limit", "too many requests", "http 429"].iter().any(|t| text.contains(t)))
}

/// `readTokenBalance`: a node error or no answer fails the read; a result that is not two
/// limbs below 2^128 is `INVALID_BALANCE` (`decodeUint256Response`).
fn balance(body: &str, id: u64) -> Result<U256, &'static str> {
    match answer(body, id) {
        Some(Answer::Result(Value::Array(items))) => {
            let limb = |v: &Value| v.as_str().map(|text| JsValue::String(text.to_owned()));
            match items.as_slice() {
                [low, high] => uint256_felts(limb(low).as_ref(), limb(high).as_ref())
                    .map(|(low, high)| U256 { high, low })
                    .ok_or(INVALID_BALANCE),
                _ => Err(INVALID_BALANCE),
            }
        }
        Some(Answer::Result(_)) => Err(INVALID_BALANCE),
        Some(Answer::Error { .. }) | None => Err(BALANCES_UNAVAILABLE),
    }
}

#[cfg(test)]
#[path = "shadow_balances_tests.rs"]
mod tests;
