//! Shadow scope records and the approved commitment disclosure.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use wallet_core::dapp::request::is_shadow_dapp_name;
use wallet_core::privacy::discovery::Walked;
use wallet_core::privacy::incoming::INCOMING_PATH;
use wallet_core::privacy::shadow_reads::{scope_commitment, ShadowCommitmentRead};
use wallet_core::send::{judge, rpc_bodies};
use wallet_core::{rpc, Felt, SecretFelt};
use zeroize::Zeroizing;

use super::config;
use super::proof_host::{public_rpc, RPC_TIMEOUT_MS};
use super::proof_open::account_scope;
use super::proof_steps::{Strk20ProofPurpose, Strk20ProofStep};
use super::shadow_balances::{
    shadow_target, ShadowBalanceRead, Strk20ShadowBalanceStep, BALANCES_UNAVAILABLE,
    INVALID_REQUEST,
};
use super::types::{PrivacyError, PrivacyReply};
use crate::dapp_multisig::still_granted;
use crate::portfolio::model::TokenConfig;
use crate::portfolio::tokens::TokenPreferences;
use crate::rpc_request::RpcResponse;
use crate::dapp_strk20_card::Strk20NoticeKind;
use crate::send::wallet_ext::PlanAccount;
use crate::strk20::{shadow_dapp_name, MAINNET_ANONYMIZER};
use crate::vault_rules::{is_wallet_origin, MAX_SHADOW_NONCES, MAX_SHADOW_SCOPES};
use crate::vault_wire::ShadowScope;
use crate::{felt, CoreError, NetworkId, WalletCore};

#[derive(uniffi::Record)]
pub struct Strk20ShadowScope {
    pub origin: String,
    pub label: String,
    pub anonymizer: String,
    pub current: bool,
    pub nonces: Vec<String>,
}

fn active_anonymizer(network: NetworkId) -> Option<Felt> {
    (network == NetworkId::Mainnet).then_some(MAINNET_ANONYMIZER)
}

#[uniffi::export]
impl WalletCore {
    /// Lists encrypted vault records for the account and its current pool, without network reads.
    pub fn strk20_shadow_scopes(
        &self,
        account_id: String,
    ) -> Result<Vec<Strk20ShadowScope>, CoreError> {
        self.with_session(false, |session| {
            let account = session
                .payload
                .record(&account_id)
                .ok_or_else(unavailable)?;
            let network = account.network();
            let route = config::route_for(network).ok_or_else(unavailable)?;
            let chain = felt::canonical(&network.chain_id());
            let pool = felt::canonical(&route.pool);
            let anonymizer = active_anonymizer(network).map(|value| felt::canonical(&value));
            Ok(scopes_of(
                &session.payload.kept.shadow_account_scopes,
                &account_id,
                &chain,
                &pool,
            )
            .map(|scope| Strk20ShadowScope {
                origin: scope.origin.clone(),
                label: scope.label.clone(),
                current: anonymizer.as_ref() == Some(&scope.anonymizer),
                anonymizer: scope.anonymizer.clone(),
                nonces: scope.nonces.clone(),
            })
            .collect())
        })
    }
}

/// The account's records on `chain` and `pool` (`listShadowAccountScopes`), in record order.
fn scopes_of<'a>(
    records: &'a [ShadowScope],
    account_id: &'a str,
    chain: &'a str,
    pool: &'a str,
) -> impl Iterator<Item = &'a ShadowScope> {
    records.iter().filter(move |scope| {
        scope.account_id == account_id && scope.chain_id == chain && scope.pool_address == pool
    })
}

/// A shadow balance read in progress, bound to the session it was prepared in: a lock or a new
/// session ends it (`Locked`). One per request; a new read means a new object.
#[derive(uniffi::Object)]
pub struct Strk20ShadowBalanceRead {
    core: Weak<WalletCore>,
    generation: u64,
    read: Mutex<ShadowBalanceRead>,
}

impl Strk20ShadowBalanceRead {
    fn step(
        &self,
        f: impl FnOnce(&mut ShadowBalanceRead) -> Strk20ShadowBalanceStep,
    ) -> Result<Strk20ShadowBalanceStep, CoreError> {
        let core = self.core.upgrade().ok_or(CoreError::Locked)?;
        if core.lock_epoch.load(Ordering::SeqCst) != self.generation {
            return Err(CoreError::Locked);
        }
        Ok(f(&mut self
            .read
            .lock()
            .unwrap_or_else(PoisonError::into_inner)))
    }
}

#[uniffi::export]
impl Strk20ShadowBalanceRead {
    /// The first step: the first `get_shadow_accounts` read.
    pub fn start(&self) -> Result<Strk20ShadowBalanceStep, CoreError> {
        self.step(ShadowBalanceRead::start)
    }

    /// Every reply to the last `Read` (by request id); returns the next step. `Done` and
    /// `Failed` end the read.
    pub fn answer(
        &self,
        responses: Vec<RpcResponse>,
    ) -> Result<Strk20ShadowBalanceStep, CoreError> {
        self.step(|read| read.answer(&responses))
    }
}

#[uniffi::export]
impl WalletCore {
    /// Opens the Shadow accounts view's balance read for one recorded scope of an unlocked
    /// wallet account (`wallet.strk20ShadowAccountBalances`): the scope's shadow accounts at its
    /// recorded nonces and the first 16, and each one's tracked-token balances on the network
    /// (`preferences`). Read-only, run only when the person asks: the node learns the scope's
    /// partial commitment and can link its shadow addresses. The viewing key stays in the core.
    /// Refusals carry the extension's text in `InvalidInput`: "Invalid shadow account balance
    /// request", "shadow account scope not recorded", "shadow account anonymizer changed",
    /// "Shadow account balances unavailable".
    pub fn prepare_strk20_shadow_balances(
        self: Arc<Self>,
        account_id: String,
        origin: String,
        label: String,
        preferences: Arc<TokenPreferences>,
    ) -> Result<Arc<Strk20ShadowBalanceRead>, CoreError> {
        if !is_wallet_origin(&origin) || !is_shadow_dapp_name(&label) {
            return Err(refused(INVALID_REQUEST));
        }
        let opened = open_scope_read(
            &self,
            &account_id,
            (&origin, &label),
            None,
            &preferences,
            BALANCES_UNAVAILABLE,
        )?;
        Ok(Arc::new(Strk20ShadowBalanceRead {
            core: Arc::downgrade(&self),
            generation: opened.acting.generation,
            read: Mutex::new(opened.read),
        }))
    }
}

pub(super) fn refused(reason: &str) -> CoreError {
    CoreError::InvalidInput {
        reason: reason.into(),
    }
}

/// A scope read [`open_scope_read`] opened, with what a sweep acts on.
pub(super) struct ScopeRead {
    pub acting: PlanAccount,
    pub route: config::Route,
    /// The scope's recorded nonces.
    pub recorded: Vec<Felt>,
    /// The network's tracked tokens, in stored order.
    pub tokens: Vec<TokenConfig>,
    pub read: ShadowBalanceRead,
}

/// Opens the read of the recorded scope of `site` (origin, label) on an unlocked wallet
/// account's chain and pool: at its recorded nonces and the scan window, or exactly `nonces` (a
/// sweep's). The viewing key is used here once, for the partial commitment. Refusals carry the
/// extension's text; anything without one is `fallback`.
pub(super) fn open_scope_read(
    core: &WalletCore,
    account_id: &str,
    (origin, label): (&str, &str),
    nonces: Option<&[Felt]>,
    preferences: &TokenPreferences,
    fallback: &'static str,
) -> Result<ScopeRead, CoreError> {
    let (acting, route, _) = account_scope(core, account_id).map_err(|error| match error {
        PrivacyError::Locked => CoreError::Locked,
        _ => refused(fallback),
    })?;
    let chain = felt::canonical(&acting.network.chain_id());
    let pool = felt::canonical(&route.pool);
    let records: Vec<ShadowScope> = core.with_session(true, |session| {
        let records = &session.payload.kept.shadow_account_scopes;
        Ok(scopes_of(records, account_id, &chain, &pool)
            .cloned()
            .collect())
    })?;
    let configured = active_anonymizer(acting.network);
    let target =
        shadow_target(&records, origin, label, configured.as_ref(), nonces).map_err(refused)?;
    let (anonymizer, scope) = configured
        .zip(shadow_dapp_name(origin, label))
        .ok_or_else(|| refused(fallback))?;
    let key = core
        .plan_viewing_key_bound(acting.generation, account_id, &chain, &pool, None)
        .map_err(|error| match error {
            CoreError::Locked => CoreError::Locked,
            _ => refused(fallback),
        })?;
    let partial = scope_commitment(&acting.account.address, &key, &anonymizer, &scope, None);
    drop(key);
    let tokens: Vec<TokenConfig> = preferences
        .tracked(acting.network)
        .into_iter()
        .map(|tracked| tracked.token)
        .collect();
    let recorded = target.recorded.clone();
    let read =
        ShadowBalanceRead::new(anonymizer, partial, target, tokens.clone()).map_err(refused)?;
    Ok(ScopeRead {
        acting,
        route,
        recorded,
        tokens,
        read,
    })
}

fn unavailable() -> CoreError {
    CoreError::InvalidInput {
        reason: "shadow account unavailable".into(),
    }
}

/// Records `nonce` (or only the scope) under `origin` and `label` in the vault. `grant`: the site
/// whose grant must still hold, `None` for the wallet's own sweep.
pub(super) fn record_scope(
    core: &WalletCore,
    acting: &PlanAccount,
    pool: Felt,
    grant: Option<&str>,
    origin: &str,
    label: &str,
    nonce: Option<Felt>,
) -> Result<(), CoreError> {
    let new_scope = scope_for(
        &acting.account_id,
        acting.network,
        pool,
        origin,
        label,
        nonce,
    );
    core.with_session(false, |session| {
        if core.lock_epoch.load(Ordering::SeqCst) != acting.generation
            || !still_granted(core.data_dir(), session, &acting.account_id, grant)
            || session.payload.record(&acting.account_id).is_none()
        {
            return Err(CoreError::Locked);
        }
        core.commit(session, |payload| {
            upsert_scope(&mut payload.kept.shadow_account_scopes, new_scope, nonce)
        })
    })
}

fn scope_for(
    account_id: &str,
    network: NetworkId,
    pool: Felt,
    origin: &str,
    label: &str,
    nonce: Option<Felt>,
) -> ShadowScope {
    ShadowScope {
        account_id: account_id.into(),
        chain_id: felt::canonical(&network.chain_id()),
        pool_address: felt::canonical(&pool),
        anonymizer: felt::canonical(&MAINNET_ANONYMIZER),
        origin: origin.into(),
        label: label.into(),
        nonces: nonce
            .map(|value| felt::canonical(&value))
            .into_iter()
            .collect(),
    }
}

/// The close-only notice a shadow request is held on before its card (`batchPrecheck`,
/// `shadowRecordRefusal`): no anonymizer on `network`, or a scope record `upsert_scope` would
/// refuse, so the person is never asked to approve what can only fail. The record still
/// re-checks after approval. None when the vault cannot be read: the approval refuses then.
pub(crate) fn notice(
    core: &WalletCore,
    account_id: &str,
    network: NetworkId,
    origin: &str,
    label: &str,
    nonce: Option<Felt>,
) -> Option<Strk20NoticeKind> {
    let Some(route) = active_anonymizer(network).and_then(|_| config::route_for(network)) else {
        return Some(Strk20NoticeKind::NoAnonymizer);
    };
    let scope = scope_for(account_id, network, route.pool, origin, label, nonce);
    let fits = core.with_session(false, |session| {
        let mut records = session.payload.kept.shadow_account_scopes.clone();
        Ok(upsert_scope(&mut records, scope, nonce).is_ok())
    });
    matches!(fits, Ok(false)).then_some(Strk20NoticeKind::RecordLimit)
}

fn upsert_scope(
    records: &mut Vec<ShadowScope>,
    new_scope: ShadowScope,
    nonce: Option<Felt>,
) -> Result<(), CoreError> {
    let existing = records.iter_mut().find(|record| {
        record.account_id == new_scope.account_id
            && record.chain_id == new_scope.chain_id
            && record.pool_address == new_scope.pool_address
            && record.anonymizer == new_scope.anonymizer
            && record.origin == new_scope.origin
            && record.label == new_scope.label
    });
    if let Some(scope) = existing {
        if let Some(nonce) = nonce {
            let position = scope
                .nonces
                .partition_point(|value| felt::parse_canonical(value) < Some(nonce));
            let text = felt::canonical(&nonce);
            if scope.nonces.get(position) != Some(&text) {
                if scope.nonces.len() == MAX_SHADOW_NONCES {
                    return Err(unavailable());
                }
                scope.nonces.insert(position, text);
            }
        }
    } else {
        if records.len() == MAX_SHADOW_SCOPES {
            return Err(unavailable());
        }
        records.push(new_scope);
    }
    Ok(())
}

pub(crate) struct CommitmentRead {
    acting: PlanAccount,
    route: config::Route,
    label: String,
    nonce: Option<Felt>,
    scope: Felt,
    phase: Phase,
    id: u64,
    deadline: u64,
}

enum Phase {
    Start,
    Chain,
    Registration,
    Incoming(Box<ShadowCommitmentRead>),
    Done,
}

pub(crate) enum CommitmentStep {
    Request(Box<Strk20ProofStep>),
    Shared(Felt),
}

impl CommitmentRead {
    pub(crate) fn new(
        core: &WalletCore,
        account_id: &str,
        origin: &str,
        label: String,
        nonce: Option<Felt>,
    ) -> Option<Self> {
        let (acting, route, _) = account_scope(core, account_id).ok()?;
        active_anonymizer(acting.network)?;
        let scope = shadow_dapp_name(origin, &label)?;
        Some(Self {
            acting,
            route,
            label,
            nonce,
            scope,
            phase: Phase::Start,
            id: 0,
            deadline: 0,
        })
    }

    fn key(&self, core: &WalletCore, origin: &str) -> Option<SecretFelt> {
        core.plan_viewing_key_bound(
            self.acting.generation,
            &self.acting.account_id,
            &felt::canonical(&self.acting.network.chain_id()),
            &felt::canonical(&self.route.pool),
            Some(origin),
        )
        .ok()
    }

    pub(crate) fn advance(
        &mut self,
        core: &WalletCore,
        origin: &str,
        reply: PrivacyReply,
    ) -> Option<CommitmentStep> {
        let phase = std::mem::replace(&mut self.phase, Phase::Done);
        let now = core.now().monotonic_ms;
        // Own the buffer even when the reply is stale or is for the wrong phase.
        let (reply, http) = match reply {
            PrivacyReply::Http {
                id, status, body, ..
            } => (None, Some((id, status, Zeroizing::new(body)))),
            other => (Some(other), None),
        };
        let step = match (phase, reply, http) {
            (Phase::Start, Some(PrivacyReply::Start { .. }), _) => {
                self.id += 1;
                self.deadline = now.saturating_add(RPC_TIMEOUT_MS);
                self.phase = Phase::Chain;
                public_rpc(
                    self.id,
                    rpc::chain_id_request(self.id),
                    Strk20ProofPurpose::ChainId,
                    self.deadline,
                )
            }
            (Phase::Chain, Some(PrivacyReply::Rpc { id, body, .. }), _)
                if id == self.id
                    && now < self.deadline
                    && matches!(
                        rpc::verify_chain_id(&body, id, self.acting.network),
                        Ok(true)
                    ) =>
            {
                self.id += 1;
                self.deadline = now.saturating_add(RPC_TIMEOUT_MS);
                self.phase = Phase::Registration;
                let body = rpc_bodies::call(
                    self.id,
                    &self.route.pool,
                    &wallet_core::selector("get_public_key"),
                    &[self.acting.account.address],
                );
                public_rpc(
                    self.id,
                    body,
                    Strk20ProofPurpose::Registration,
                    self.deadline,
                )
            }
            (Phase::Registration, Some(PrivacyReply::Rpc { id, body, .. }), _)
                if id == self.id && now < self.deadline =>
            {
                let key = self.key(core, origin)?;
                let own = wallet_core::stark_public_key(&key)
                    .ok()
                    .and_then(|key| felt::parse_non_zero(&key))?;
                if !matches!(judge::single_felt(judge::answer(&body, id)), judge::CallAnswer::Value(Some(key)) if key == own)
                {
                    return None;
                }
                self.deadline = now.saturating_add(config::routing().limits.discovery_budget_ms);
                let walk = ShadowCommitmentRead::new(
                    self.route.pool,
                    self.acting.account.address,
                    config::routing().limits.discovered_notes,
                );
                self.incoming(walk, &key)
            }
            (Phase::Incoming(walk), _, Some((id, status, body)))
                if id == self.id && now < self.deadline =>
            {
                let key = self.key(core, origin)?;
                match walk.on_reply(status, &body).ok()? {
                    Walked::More(walk) => self.incoming(walk, &key),
                    Walked::Done(()) => {
                        let commitment = scope_commitment(
                            &self.acting.account.address,
                            &key,
                            &MAINNET_ANONYMIZER,
                            &self.scope,
                            self.nonce.as_ref(),
                        );
                        record_scope(
                            core,
                            &self.acting,
                            self.route.pool,
                            Some(origin),
                            origin,
                            &self.label,
                            self.nonce,
                        )
                        .ok()?;
                        return Some(CommitmentStep::Shared(commitment));
                    }
                }
            }
            _ => return None,
        };
        Some(CommitmentStep::Request(Box::new(step)))
    }

    fn incoming(&mut self, walk: ShadowCommitmentRead, key: &SecretFelt) -> Strk20ProofStep {
        let body = walk.body(key).to_vec();
        self.id += 1;
        self.phase = Phase::Incoming(Box::new(walk));
        Strk20ProofStep::Post {
            id: self.id,
            url: format!("{}{}", self.route.discovery_url, INCOMING_PATH),
            body,
            purpose: Strk20ProofPurpose::IncomingState,
            deadline_ms: self.deadline,
            max_response_bytes: wallet_core::privacy::MAX_RESPONSE_BYTES as u64,
        }
    }
}
