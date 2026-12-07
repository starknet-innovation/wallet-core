//! Confirmation and one-shot relay submission for a sponsored self-shield.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};

use wallet_core::activity::store::{kind_text, Entry};
use wallet_core::allowances::calls::{record_submitted, AllowanceOwner};
use wallet_core::gasless::sponsored_shield::{self, Quote};
use wallet_core::history::activity::ActivityKind;
use wallet_core::privacy::{self, config::Route, prepare::Prepared};
use wallet_core::send::maturity::MaturityScope;
use wallet_core::send::proof_relay::{self, FeeWithdrawal, PendingRelay};
use wallet_core::send::{call_decode::Known, calls::erc20_approve};
use wallet_core::send::{judge, rpc_bodies};
use wallet_core::Felt;
use zeroize::Zeroizing;

use super::activity::{self, Operation};
use super::maturity::{self, MaturityAccess};
use super::proof_host::{public_rpc, RPC_TIMEOUT_MS};
use super::proof_steps::{Strk20ProofError as Refusal, Strk20ProofPurpose, Strk20ProofStep};
use super::shield::{CheckedShield, Shield, ShieldChecks};
use super::types::PrivacyError;
use crate::send::wallet_ext::PlanAccount;
use crate::wallet::guard;
use crate::wallet_accounts::{sign_for, signing_record};
use crate::{felt, CoreError, WalletCore};

pub(super) const SPONSOR_URL: &str =
    "https://wallet.nodes.starknet.org/api/sponsored-shield/mainnet";
pub(super) const SPONSOR_RPC_ID: &str = "bramble-strk20";
pub(super) const QUOTE_ID: u64 = 1 << 34;
const CHECK_ID: u64 = 1 << 30;
const VALIDITY_ID: u64 = QUOTE_ID + 1;
const TIP_ID: u64 = VALIDITY_ID + 1;
const EXECUTE_ID: u64 = TIP_ID + 1;

pub(super) struct Offer {
    pub quote: Quote,
    pub unix_ms: u64,
    pub observed_ms: u64,
}

impl Offer {
    fn time(&self, monotonic_ms: u64) -> Option<u64> {
        self.unix_ms
            .checked_add(monotonic_ms.checked_sub(self.observed_ms)?)
    }

    fn live(&self, monotonic_ms: u64) -> bool {
        self.time(monotonic_ms)
            .is_some_and(|unix_ms| self.quote.live(unix_ms / 1_000, 10))
    }

    fn write_deadline(&self, monotonic_ms: u64) -> Option<u64> {
        let unix_ms = self.time(monotonic_ms)?;
        let remaining_ms = self
            .quote
            .execute_before
            .saturating_mul(1_000)
            .checked_sub(unix_ms)?;
        Some(monotonic_ms.saturating_add(remaining_ms.min(proof_relay::TIMEOUT_MS)))
    }
}

#[derive(uniffi::Record)]
pub struct Strk20SponsoredShieldReview {
    pub amount: String,
    pub token_symbol: String,
    pub recipient: String,
    pub activates: bool,
    pub sponsor: String,
    /// The sponsor pays this fee, in STRK base units.
    pub pool_fee_fri: String,
    pub estimated_network_fee_fri: Option<String>,
    pub authorized_caller: String,
    pub authorization_starts_at: u64,
    pub authorization_expires_at: u64,
}

#[derive(uniffi::Enum)]
pub enum Strk20SponsoredShieldReply {
    Confirm,
    Rpc { id: u64, body: String },
    Http { id: u64, status: u16, body: Vec<u8> },
    TransportFailure { id: u64 },
}

#[derive(uniffi::Enum)]
pub enum Strk20SponsoredShieldStep {
    Check {
        step: Strk20ProofStep,
    },
    /// Send once with no redirects, retries, or caching. Confirmation has already been consumed.
    Execute {
        id: u64,
        url: String,
        body: Vec<u8>,
        deadline_ms: u64,
        max_response_bytes: u64,
    },
    Submitted {
        transaction_hash: String,
    },
    OutcomeUnknown,
}

enum Stage {
    Review,
    Checking {
        checks: Box<ShieldChecks>,
        deadline: u64,
    },
    Validity {
        deadline: u64,
    },
    Tip {
        validity: Felt,
        deadline: u64,
    },
    Execute(PendingRelay),
    Closed,
}

struct State {
    stage: Stage,
    prepared: Option<Prepared>,
}

#[derive(uniffi::Object)]
pub struct Strk20SponsoredShieldPlan {
    core: Weak<WalletCore>,
    acting: PlanAccount,
    route: Route,
    shield: Arc<Shield>,
    checked: CheckedShield,
    offer: Offer,
    maturity: MaturityAccess,
    scope: MaturityScope,
    state: Mutex<State>,
}

impl Strk20SponsoredShieldPlan {
    pub(super) fn new(
        core: &Arc<WalletCore>,
        acting: &PlanAccount,
        route: &Route,
        shield: Arc<Shield>,
        checked: CheckedShield,
        prepared: Prepared,
        offer: Offer,
    ) -> Result<Arc<Self>, Refusal> {
        if !offer.live(core.now().monotonic_ms) {
            return Err(Refusal::SponsoredShieldExpired);
        }
        let scope = MaturityScope::of(acting.network, &acting.account.address, route.pool)
            .ok_or(Refusal::Refused)?;
        Ok(Arc::new(Self {
            core: Arc::downgrade(core),
            acting: acting.clone(),
            route: route.clone(),
            shield,
            checked,
            offer,
            scope,
            maturity: MaturityAccess::new(core),
            state: Mutex::new(State {
                stage: Stage::Review,
                prepared: Some(prepared),
            }),
        }))
    }

    fn advance_current(
        &self,
        state: &mut State,
        reply: Strk20SponsoredShieldReply,
    ) -> Result<Strk20SponsoredShieldStep, Refusal> {
        let stage = std::mem::replace(&mut state.stage, Stage::Closed);
        if let Stage::Execute(relay) = stage {
            return Ok(self.settle(relay, reply));
        }
        if matches!(stage, Stage::Closed) {
            return Err(PrivacyError::PlanClosed.into());
        }
        let core = self.core.upgrade().ok_or(PrivacyError::PlanClosed)?;
        if core.session_generation() != Some(self.acting.generation) {
            return Err(PrivacyError::Locked.into());
        }
        let now = core.now();
        if !self.offer.live(now.monotonic_ms) {
            return Err(Refusal::SponsoredShieldExpired);
        }
        let deadline_ms = now.monotonic_ms.saturating_add(RPC_TIMEOUT_MS);
        match stage {
            Stage::Review if matches!(reply, Strk20SponsoredShieldReply::Confirm) => {
                self.shield.check_recipient(&core, &self.acting)?;
                let mut checks = Box::new(ShieldChecks::new(
                    &self.shield,
                    Some(self.checked),
                    CHECK_ID,
                ));
                checks.sponsor(&self.shield);
                self.next_check(state, checks, deadline_ms)
            }
            Stage::Checking {
                mut checks,
                deadline,
            } => {
                let (id, body) = checked_rpc(reply, now.monotonic_ms, deadline)?;
                checks.accept(&self.shield, id, &body)?;
                self.next_check(state, checks, deadline_ms)
            }
            Stage::Validity { deadline } => {
                let (id, body) = checked_rpc(reply, now.monotonic_ms, deadline)?;
                if id != VALIDITY_ID {
                    return Err(PrivacyError::OutOfOrder.into());
                }
                let judge::CallAnswer::Value(Some(validity)) =
                    judge::single_felt(judge::answer(&body, id))
                else {
                    return Err(Refusal::ServiceUnavailable);
                };
                state.stage = Stage::Tip {
                    validity,
                    deadline: deadline_ms,
                };
                Ok(Strk20SponsoredShieldStep::Check {
                    step: public_rpc(
                        TIP_ID,
                        rpc_bodies::block_number(TIP_ID),
                        Strk20ProofPurpose::BlockNumber,
                        deadline_ms,
                    ),
                })
            }
            Stage::Tip { validity, deadline } => {
                let (id, body) = checked_rpc(reply, now.monotonic_ms, deadline)?;
                if id != TIP_ID {
                    return Err(PrivacyError::OutOfOrder.into());
                }
                let next_block = judge::block_number(judge::answer(&body, id))
                    .and_then(|tip| tip.checked_add(1))
                    .ok_or(Refusal::ServiceUnavailable)?;
                let prepared = state.prepared.take().ok_or(Refusal::Refused)?;
                if !privacy::within_proof_window(prepared.proving_block, next_block, &validity) {
                    return Err(Refusal::SponsoredShieldExpired);
                }
                self.dispatch(state, &core, prepared)
            }
            _ => Err(PrivacyError::OutOfOrder.into()),
        }
    }

    fn next_check(
        &self,
        state: &mut State,
        checks: Box<ShieldChecks>,
        deadline: u64,
    ) -> Result<Strk20SponsoredShieldStep, Refusal> {
        let step = if let Some(request) = checks.request(&self.shield, &self.acting, &self.route)? {
            state.stage = Stage::Checking { checks, deadline };
            public_rpc(request.id, request.body, request.purpose, deadline)
        } else {
            state.stage = Stage::Validity { deadline };
            public_rpc(
                VALIDITY_ID,
                privacy::proof_validity_request(VALIDITY_ID, &self.scope.pool),
                Strk20ProofPurpose::ProofValidity,
                deadline,
            )
        };
        Ok(Strk20SponsoredShieldStep::Check { step })
    }

    fn dispatch(
        &self,
        state: &mut State,
        core: &WalletCore,
        mut prepared: Prepared,
    ) -> Result<Strk20SponsoredShieldStep, Refusal> {
        self.shield.check_recipient(core, &self.acting)?;
        let deposit = FeeWithdrawal {
            token: self.shield.token_address,
            recipient: self.acting.account.address,
            amount: u128::try_from(self.shield.amount).map_err(|_| Refusal::Refused)?,
        };
        let claim = prepared.claim.take().ok_or(Refusal::Refused)?;
        let call = &prepared.proof.call;
        let proof = &prepared.proof.proof;
        let (relay, body, deadline_ms) = core
            .with_session(false, |session| {
                if core.lock_epoch.load(Ordering::SeqCst) != self.acting.generation {
                    return Err(CoreError::Locked);
                }
                let now = core.now().monotonic_ms;
                let Some(deadline_ms) = self
                    .offer
                    .write_deadline(now)
                    .filter(|_| self.offer.live(now))
                else {
                    return Ok(Err(Refusal::SponsoredShieldExpired));
                };
                let record = signing_record(&session.payload, &self.acting.account_id)?;
                if felt::parse_non_zero(&record.public_key) != Some(self.acting.account.public_key)
                {
                    return Err(CoreError::Locked);
                }
                let signature = sign_for(
                    &session.payload,
                    record,
                    &felt::canonical(&self.offer.quote.message_hash),
                )?;
                let (Some(r), Some(s)) = (felt::parse(&signature.r), felt::parse(&signature.s))
                else {
                    return Ok(Err(Refusal::Refused));
                };
                let body = sponsored_shield::execute_body(
                    SPONSOR_RPC_ID,
                    self.acting.account.address,
                    &self.offer.quote,
                    &self.acting.account.signature(r, s),
                    call,
                    proof,
                );
                Ok(PendingRelay::begin_deposit(
                    &self.maturity.host(),
                    &self.scope,
                    claim,
                    call,
                    proof,
                    deposit,
                    self.checked.activate.then_some(self.shield.own_key),
                )
                .map(|relay| (relay, body, deadline_ms))
                .map_err(Refusal::from))
            })
            .map_err(|_| PrivacyError::Locked)??;
        state.stage = Stage::Execute(relay);
        Ok(Strk20SponsoredShieldStep::Execute {
            id: EXECUTE_ID,
            url: SPONSOR_URL.into(),
            body: body.to_vec(),
            deadline_ms,
            max_response_bytes: proof_relay::MAX_REPLY_BYTES as u64,
        })
    }

    fn settle(
        &self,
        relay: PendingRelay,
        reply: Strk20SponsoredShieldReply,
    ) -> Strk20SponsoredShieldStep {
        if let Strk20SponsoredShieldReply::Http { id, status, body } = reply {
            let body = Zeroizing::new(body);
            if id == EXECUTE_ID {
                if let Some(hash) = sponsored_shield::judge_execute(SPONSOR_RPC_ID, status, &body) {
                    let transaction_hash = felt::canonical(&hash);
                    if relay.record_hash(&self.maturity.host(), hash) {
                        if let Some(core) = self.core.upgrade() {
                            self.record_submission(&core, &transaction_hash);
                        }
                    }
                    return Strk20SponsoredShieldStep::Submitted { transaction_hash };
                }
            }
        }
        Strk20SponsoredShieldStep::OutcomeUnknown
    }
    fn record_submission(&self, core: &WalletCore, hash: &str) {
        let network = self.acting.network;
        if let Some(owner) = AllowanceOwner::of(network, &self.acting.account.address) {
            let call = erc20_approve(self.shield.token_address, self.scope.pool, self.shield.raw);
            let known = Known {
                tokens: &crate::networks::info(network).tokens,
                nft_contracts: &[],
            };
            crate::allowances::with_allowance_log(&core.data_dir, |log| {
                record_submitted(log, &[call], &owner, &known, hash, &Default::default());
            });
        }
        let Some(submitted_at) = self.offer.time(core.now().monotonic_ms) else {
            return;
        };
        let mut entry = Entry {
            account_id: self.acting.account_id.clone(),
            hash: hash.into(),
            network_id: network.catalog_id().into(),
            kind: kind_text(ActivityKind::Invoke).into(),
            status: "pending".into(),
            summary: String::new(),
            submitted_at,
            origin: Some("wallet".into()),
            fee_payer: Some("sponsor".into()),
            amount: None,
            token: None,
            token_address: None,
            counterparty: None,
            direction: None,
            failure_notice: None,
            relay: None,
            fee_paid: None,
            finalized_on_l1: None,
            not_found_count: None,
            seen_on_chain: None,
            submitted_price: None,
            user_fee: None,
        };
        activity::row(
            Operation::Shield {
                activates: self.checked.activate,
            },
            &self.shield.entered,
            &self.shield.token,
            self.shield.token_address,
            self.shield.recipient,
            self.acting.account.address,
        )
        .fill(&mut entry);
        crate::activity::with_log(&core.data_dir, |log| log.record(entry));
    }
}

fn checked_rpc(
    reply: Strk20SponsoredShieldReply,
    now: u64,
    deadline: u64,
) -> Result<(u64, String), Refusal> {
    match reply {
        Strk20SponsoredShieldReply::Rpc { id, body } if now < deadline => Ok((id, body)),
        Strk20SponsoredShieldReply::Rpc { .. }
        | Strk20SponsoredShieldReply::TransportFailure { .. } => Err(Refusal::ServiceUnavailable),
        _ => Err(PrivacyError::OutOfOrder.into()),
    }
}

#[uniffi::export]
impl Strk20SponsoredShieldPlan {
    /// Shows the frozen deposit and authorization. This review never changes to self-paid.
    pub fn review(&self) -> Strk20SponsoredShieldReview {
        Strk20SponsoredShieldReview {
            amount: self.shield.amount_display(),
            token_symbol: self.shield.token.symbol.clone(),
            recipient: felt::canonical(&self.shield.recipient),
            activates: self.checked.activate,
            sponsor: "Starknet Foundation".into(),
            pool_fee_fri: self.checked.fee.to_string(),
            estimated_network_fee_fri: self
                .offer
                .quote
                .estimated_network_fee
                .map(|fee| format!("{fee:#x}")),
            authorized_caller: felt::canonical(&self.offer.quote.caller),
            authorization_starts_at: self.offer.quote.execute_after,
            authorization_expires_at: self.offer.quote.execute_before,
        }
    }

    pub fn advance(
        &self,
        reply: Strk20SponsoredShieldReply,
    ) -> Result<Strk20SponsoredShieldStep, Refusal> {
        let _file = maturity::lock_file();
        let mut state = guard(&self.state);
        self.advance_current(&mut state, reply).inspect_err(|_| {
            state.stage = Stage::Closed;
            state.prepared = None;
        })
    }

    /// Dismisses the plan. A write already handed off remains in the maturity journal.
    pub fn cancel(&self) {
        let mut state = guard(&self.state);
        state.stage = Stage::Closed;
        state.prepared = None;
    }
}
