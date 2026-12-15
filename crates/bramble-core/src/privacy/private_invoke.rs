//! A dapp's private invoke, from public quote through the journaled relay handoff.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use wallet_core::catalog::TokenInfo;
use wallet_core::privacy::prepare::{PrepareStep, Prepared, ProofPreparation};
use wallet_core::privacy::proof::ReviewedAction;
use wallet_core::privacy::{self, FeeAnswer};
use wallet_core::send::maturity::MaturityScope;
use wallet_core::send::proof_relay::{self, FeeBound, FeeWithdrawal, PendingRelay};
use wallet_core::send::{judge, rpc_bodies};
use wallet_core::{rpc, Felt};
use zeroize::Zeroize;

use super::activity;
use super::config::{self, Paymaster, Route};
use super::maturity::{self, MaturityAccess};
use super::proof_host::{proof_request, public_rpc, WalletProofHost, RPC_TIMEOUT_MS};
use super::proof_open::account_scope;
use super::proof_steps::{Strk20ProofPurpose, Strk20ProofStep};
use super::spend_quote::REVIEW_MS;
use super::types::PrivacyReply;
use crate::activity::with_log;
use crate::clock::ClockReading;
use crate::dapp::strk20_invoke_request::InvokeRequest;
use crate::send::wallet_ext::PlanAccount;
use crate::{felt, NetworkId, WalletCore};

#[path = "private_invoke_policy.rs"]
mod policy;
pub(crate) use policy::poisoned;
#[path = "private_invoke_submission.rs"]
mod submission;
#[path = "private_invoke_transport.rs"]
mod transport;
pub(crate) use transport::set_time;
pub(crate) use transport::summaries;
pub use transport::Strk20RelayRequest;
use transport::{http_reply, pool_fee, read_felt, rpc_reply, rpc_step, Request};

#[derive(uniffi::Record)]
pub struct Strk20InvokeFee {
    pub recipient: String,
    pub token: String,
    /// Base units.
    pub amount: String,
    pub expires_at_ms: u64,
}

pub(crate) enum InvokeStep {
    Proof(Strk20ProofStep),
    Quote(Strk20RelayRequest),
    Review(Strk20InvokeFee),
    Execute(Strk20RelayRequest),
    Submitted(Felt),
}

struct Terms {
    pool_fee: u128,
    fee: FeeWithdrawal,
    quoted: ClockReading,
}

enum Stage {
    Start,
    Chain(Request),
    Fee(Request),
    Quote(Request, u128),
    Review,
    ConfirmFee(Request),
    Proof,
    Keys {
        request: Request,
        block: u64,
        address: Felt,
        remaining: VecDeque<Felt>,
    },
    RecheckFee(Request, Box<Prepared>),
    Validity(Request, Box<Prepared>),
    Tip(Request, Box<Prepared>, Felt),
    Execute(Request, PendingRelay),
    Done,
}

pub(crate) struct PrivateInvoke {
    acting: PlanAccount,
    route: Route,
    scope: MaturityScope,
    maturity: MaturityAccess,
    paymaster: Paymaster,
    fee_token: Felt,
    request: InvokeRequest,
    actions: Vec<ReviewedAction>,
    /// The tracked tokens at approval, on which a revoke is exempt from the poisoning gate.
    tokens: Vec<TokenInfo>,
    withdrawals: Vec<FeeWithdrawal>,
    stage: Stage,
    next_id: u64,
    terms: Option<Terms>,
    prep: Option<ProofPreparation>,
    keys: BTreeMap<Felt, Felt>,
    /// The host's Unix time at confirmation: the activity row's submission time.
    confirmed_at: u64,
    /// The wallet's own shadow sweep (`shadow_sweep`), not a site's request: no grant to hold.
    sweep: bool,
}

impl PrivateInvoke {
    pub(crate) fn new(
        core: &WalletCore,
        account: &str,
        origin: &str,
        request: InvokeRequest,
        tokens: Vec<TokenInfo>,
    ) -> Option<Self> {
        let actions = request.bound_actions(origin)?;
        // Every action the proof carries must be a write this core accepts.
        if !actions
            .iter()
            .all(|action| core.strk20_allows(super::Strk20Write::of_action(action)))
        {
            return None;
        }
        let (acting, route, scope) = account_scope(core, account).ok()?;
        if acting.network != NetworkId::Mainnet {
            return None;
        }
        let paymaster = config::paymaster_for(acting.network)?;
        let fee_token = felt::parse_non_zero(&paymaster.fee_asset)?;
        let withdrawals = actions
            .iter()
            .filter_map(|action| match *action {
                ReviewedAction::Withdraw {
                    recipient,
                    token,
                    amount,
                } => Some(u128::try_from(amount).ok().map(|amount| FeeWithdrawal {
                    token,
                    recipient,
                    amount,
                })),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            acting,
            route,
            scope,
            maturity: MaturityAccess::new(core),
            paymaster,
            fee_token,
            request,
            actions,
            tokens,
            withdrawals,
            stage: Stage::Start,
            next_id: 1 << 40,
            terms: None,
            prep: None,
            keys: BTreeMap::new(),
            confirmed_at: 0,
            sweep: false,
        })
    }

    /// This invoke as the wallet's own shadow sweep: its origin only binds the shadow account,
    /// no site grant is rechecked, and its activity row is the sweep's.
    pub(crate) fn wallet_sweep(mut self) -> Self {
        self.sweep = true;
        self
    }

    /// The site whose grant every key use and the relay handoff recheck; none for a sweep.
    fn site<'a>(&self, origin: &'a str) -> Option<&'a str> {
        (!self.sweep).then_some(origin)
    }

    pub(crate) fn dispatched(&self) -> bool {
        matches!(self.stage, Stage::Execute(..))
    }

    pub(crate) fn advance(
        &mut self,
        core: &Arc<WalletCore>,
        origin: &str,
        mut reply: PrivacyReply,
    ) -> Option<InvokeStep> {
        let now = core.now();
        let _lock = maturity::lock_file();
        let stage = std::mem::replace(&mut self.stage, Stage::Done);
        let result = self.step(core, origin, &now, stage, &mut reply);
        if let PrivacyReply::Http { body, .. } = &mut reply {
            body.zeroize();
        }
        result
    }

    fn step(
        &mut self,
        core: &Arc<WalletCore>,
        origin: &str,
        now: &ClockReading,
        stage: Stage,
        reply: &mut PrivacyReply,
    ) -> Option<InvokeStep> {
        let at = now.monotonic_ms;
        Some(match stage {
            Stage::Start if matches!(reply, PrivacyReply::Start { .. }) => {
                let request = self.next(at, RPC_TIMEOUT_MS);
                let step = rpc_step(
                    &request,
                    rpc::chain_id_request(request.id),
                    Strk20ProofPurpose::ChainId,
                );
                self.stage = Stage::Chain(request);
                step
            }
            Stage::Chain(request) => {
                let body = rpc_reply(reply, &request, at)?;
                if !rpc::verify_chain_id(body, request.id, self.acting.network).ok()? {
                    return None;
                }
                self.read_fee(at, None)
            }
            Stage::Fee(request) => {
                let fee = pool_fee(reply, &request, at)?;
                let request = self.next(at, proof_relay::TIMEOUT_MS);
                let body = proof_relay::quote_body(request.id, &self.scope.pool, &self.fee_token);
                let step = InvokeStep::Quote(request.relay(&self.paymaster.url, &body));
                self.stage = Stage::Quote(request, fee);
                step
            }
            Stage::Quote(request, pool_fee) => {
                let (status, bytes) = http_reply(reply, &request, at)?;
                let fee = proof_relay::judge_quote(
                    request.id,
                    status,
                    bytes,
                    self.acting.account.address,
                    self.fee_token,
                    FeeBound::Exact(pool_fee),
                )
                .ok()?;
                self.terms = Some(Terms {
                    pool_fee,
                    fee,
                    quoted: now.clone(),
                });
                self.stage = Stage::Review;
                InvokeStep::Review(Strk20InvokeFee {
                    recipient: felt::canonical(&fee.recipient),
                    token: felt::canonical(&fee.token),
                    amount: fee.amount.to_string(),
                    expires_at_ms: at.saturating_add(REVIEW_MS),
                })
            }
            Stage::ConfirmFee(request) => {
                let terms = self.live_terms(now)?;
                if terms.pool_fee != pool_fee(reply, &request, at)? {
                    return None;
                }
                self.start_proof(core, origin, at, terms.fee)?
            }
            Stage::Proof => {
                set_time(reply, at);
                let weak = Arc::downgrade(core);
                self.live_terms(now)?;
                let mut prep = self.prep.take()?;
                let step = prep
                    .advance(
                        &self.host(&weak, origin),
                        std::mem::replace(reply, PrivacyReply::WaitElapsed { now_ms: at }),
                    )
                    .ok()?;
                self.prep = Some(prep);
                self.proof_step(core, origin, at, step)?
            }
            Stage::Keys {
                request,
                block,
                address,
                remaining,
            } => {
                let key = read_felt(reply, &request, at)?;
                if key == Felt::ZERO
                    || (address == self.acting.account.address
                        && self.keys.get(&address) != Some(&key))
                {
                    return None;
                }
                self.keys.insert(address, key);
                self.next_key(core, origin, at, block, remaining)?
            }
            Stage::RecheckFee(request, prepared) => {
                if self.live_terms(now)?.pool_fee != pool_fee(reply, &request, at)? {
                    return None;
                }
                let request = self.next(at, RPC_TIMEOUT_MS);
                let step = rpc_step(
                    &request,
                    privacy::proof_validity_request(request.id, &self.scope.pool),
                    Strk20ProofPurpose::ProofValidity,
                );
                self.stage = Stage::Validity(request, prepared);
                step
            }
            Stage::Validity(request, prepared) => {
                let validity = read_felt(reply, &request, at)?;
                let request = self.next(at, RPC_TIMEOUT_MS);
                let step = rpc_step(
                    &request,
                    rpc_bodies::block_number(request.id),
                    Strk20ProofPurpose::BlockNumber,
                );
                self.stage = Stage::Tip(request, prepared, validity);
                step
            }
            Stage::Tip(request, mut prepared, validity) => {
                let body = rpc_reply(reply, &request, at)?;
                let next = judge::block_number(judge::answer(body, request.id))?.checked_add(1)?;
                if !privacy::within_proof_window(prepared.proving_block, next, &validity) {
                    return None;
                }
                self.dispatch(core, origin, now, &mut prepared)?
            }
            Stage::Execute(request, relay) => {
                let (status, bytes) = http_reply(reply, &request, 0)?;
                let hash = proof_relay::judge_execute(request.id, status, bytes)?;
                if relay.record_hash(&self.maturity.host(), hash) {
                    let (account, network) = (&self.acting.account_id, self.acting.network);
                    let hash_text = felt::canonical(&hash);
                    let mut entry =
                        activity::relayed(account, network, &hash_text, self.confirmed_at);
                    entry.summary = if self.sweep {
                        activity::SHADOW_SWEEP.into()
                    } else {
                        activity::private_invoke(origin, self.actions.len())
                    };
                    with_log(&core.data_dir, |log| log.record(entry));
                }
                InvokeStep::Submitted(hash)
            }
            _ => return None,
        })
    }

    /// `unix_ms` is the host's Unix time, recorded as the activity row's submission time.
    pub(crate) fn confirm(&mut self, core: &WalletCore, unix_ms: u64) -> Option<InvokeStep> {
        if !matches!(self.stage, Stage::Review) {
            return None;
        }
        self.confirmed_at = unix_ms;
        self.stage = Stage::Done;
        let now = core.now();
        self.live_terms(&now)?;
        self.current_policy(core)?;
        let request = self.next(now.monotonic_ms, RPC_TIMEOUT_MS);
        let step = rpc_step(
            &request,
            privacy::pool_fee_request(request.id, &self.route.pool_address),
            Strk20ProofPurpose::PoolFee,
        );
        self.stage = Stage::ConfirmFee(request);
        Some(step)
    }

    fn proof_step(
        &mut self,
        core: &Arc<WalletCore>,
        origin: &str,
        now: u64,
        step: PrepareStep,
    ) -> Option<InvokeStep> {
        match step {
            PrepareStep::Gate => {
                self.current_policy(core)?;
                let block = self.prep.as_ref()?.gate_block()?;
                let mut accounts = VecDeque::from([self.acting.account.address]);
                for action in &self.actions {
                    if let ReviewedAction::Transfer { recipient, .. }
                    | ReviewedAction::OpenTransfer { recipient, .. } = action
                    {
                        if !accounts.contains(recipient) {
                            accounts.push_back(*recipient);
                        }
                    }
                }
                self.next_key(core, origin, now, block, accounts)
            }
            PrepareStep::Request(request) => {
                let deadline = self.prep.as_ref()?.deadline_ms().unwrap_or(u64::MAX);
                self.stage = Stage::Proof;
                Some(InvokeStep::Proof(
                    proof_request(request, now, deadline).ok()?,
                ))
            }
            PrepareStep::Proved(prepared) => {
                self.prep = None;
                Some(self.read_fee(now, Some(Box::new(prepared))))
            }
            _ => None,
        }
    }

    fn next_key(
        &mut self,
        core: &Arc<WalletCore>,
        origin: &str,
        now: u64,
        block: u64,
        mut remaining: VecDeque<Felt>,
    ) -> Option<InvokeStep> {
        if let Some(address) = remaining.pop_front() {
            let request = self.next(now, RPC_TIMEOUT_MS);
            let body = rpc_bodies::call_at_number(
                request.id,
                &self.scope.pool,
                &wallet_core::selector("get_public_key"),
                &[address],
                block,
            );
            let step = rpc_step(&request, body, Strk20ProofPurpose::Registration);
            self.stage = Stage::Keys {
                request,
                block,
                address,
                remaining,
            };
            return Some(step);
        }
        self.current_policy(core)?;
        let weak = Arc::downgrade(core);
        let mut prep = self.prep.take()?;
        let step = prep.gate_passed(&self.host(&weak, origin)).ok()?;
        self.prep = Some(prep);
        self.proof_step(core, origin, now, step)
    }

    fn current_policy(&self, core: &WalletCore) -> Option<()> {
        let trusted = core.trusted_recipients(self.acting.network).ok()?;
        let sender = &self.acting.account.address;
        (!poisoned(&self.actions, sender, &trusted, &self.tokens)).then_some(())
    }

    fn host<'a>(
        &'a self,
        core: &'a std::sync::Weak<WalletCore>,
        origin: &'a str,
    ) -> WalletProofHost<'a> {
        WalletProofHost {
            core,
            acting: &self.acting,
            maturity: &self.maturity,
            dapp_origin: self.site(origin),
            keys: self
                .keys
                .iter()
                .map(|(&address, &key)| (address, key))
                .collect(),
        }
    }

    fn live_terms(&self, now: &ClockReading) -> Option<&Terms> {
        self.terms.as_ref().filter(|terms| {
            now.elapsed_since(&terms.quoted.boot_id, terms.quoted.monotonic_ms)
                .is_some_and(|elapsed| elapsed < REVIEW_MS)
        })
    }

    fn next(&mut self, now: u64, timeout: u64) -> Request {
        self.next_id += 1;
        Request {
            id: self.next_id,
            deadline: now.saturating_add(timeout),
        }
    }

    fn read_fee(&mut self, now: u64, prepared: Option<Box<Prepared>>) -> InvokeStep {
        let request = self.next(now, RPC_TIMEOUT_MS);
        let step = rpc_step(
            &request,
            privacy::pool_fee_request(request.id, &self.route.pool_address),
            Strk20ProofPurpose::PoolFee,
        );
        self.stage = match prepared {
            Some(prepared) => Stage::RecheckFee(request, prepared),
            None => Stage::Fee(request),
        };
        step
    }
}
