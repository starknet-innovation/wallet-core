//! STRK20 approvals for registration and private balance disclosure. The session owns the
//! preparation and send plans so a withdrawn, revoked or stale approval cannot drive them.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use starknet_wallet_core::dapp::{
    chain::network_for_chain_id, grants::granted_account, invoke::invoke_result, WalletRpcError,
};
use starknet_wallet_core::js::json::JsValue;
use wallet_core::privacy::types::{DisclosedBalance, PrivacyStep as CorePrivacyStep};
use zeroize::Zeroize;

use crate::allowances::{token_infos, trusted_tokens};
use crate::dapp::strk20_invoke_request::InvokeRequest;
use crate::dapp_cards::DappCard;
use crate::dapp_chain::refused;
use crate::dapp_session::{
    error, result, settled, Card, DappReply, DappSession, DappSettled, Shape, Waiter,
};
use crate::privacy::private_invoke::{
    self, InvokeStep, PrivateInvoke, Strk20InvokeFee, Strk20RelayRequest,
};
use crate::privacy::shadow::{CommitmentRead, CommitmentStep};
use crate::wallet::guard;
use crate::{
    felt, NetworkId, PrivacyReadPlan, PrivacyReply, PrivacyStep, SendStep, StepReply,
    Strk20ProofError, Strk20ProofSession, Strk20ProofStep, TransferPlan, TransferReview,
};
use wallet_core::catalog::TokenInfo;
use wallet_core::Felt;

pub(crate) enum Strk20Request {
    /// `spec`: asked as `wallet_strk20InvokeTransaction`'s `register` action.
    Register {
        spec: bool,
    },
    Invoke(InvokeRequest),
    Balances(Vec<String>),
    ShadowCommitment {
        label: String,
        nonce: Option<Felt>,
    },
}

pub(crate) struct Strk20Card {
    request: Strk20Request,
    account_id: String,
    address: String,
    network: NetworkId,
    generation: u64,
    address_poisoning: bool,
}

impl Strk20Card {
    pub(crate) fn card(&self) -> DappCard {
        let account_id = self.account_id.clone();
        let address = self.address.clone();
        let network = self.network;
        match &self.request {
            Strk20Request::Invoke(request) => DappCard::Strk20Invoke {
                account_id,
                address,
                network,
                actions: private_invoke::summaries(request),
                address_poisoning: self.address_poisoning,
            },
            Strk20Request::Register { .. } => DappCard::Strk20Register {
                account_id,
                address,
                network,
            },
            Strk20Request::ShadowCommitment { label, nonce } => DappCard::Strk20ShadowCommitment {
                account_id,
                address,
                network,
                label: label.clone(),
                nonce: nonce.as_ref().map(felt::canonical),
                anonymizer: felt::canonical(&crate::strk20::MAINNET_ANONYMIZER),
            },
            Strk20Request::Balances(tokens) => DappCard::Strk20Balances {
                account_id,
                address,
                network,
                tokens: tokens.clone(),
            },
        }
    }
}

/// Check under the wallet session lock before lending a key or making a signature.
pub(crate) fn origin_still_granted(
    payload: &crate::account_store::VaultPayload,
    account_id: &str,
    origin: Option<&str>,
) -> bool {
    origin.is_none_or(|origin| {
        granted_account(
            &payload.kept.origin_grants,
            payload.active_account_id.as_deref(),
            origin,
        ) == Some(account_id)
    })
}

enum Work {
    Read(Arc<PrivacyReadPlan>),
    Invoke(Box<PrivateInvoke>),
    Commitment(Box<CommitmentRead>),
    Prove(Arc<Strk20ProofSession>),
    Send(Arc<TransferPlan>),
}

pub(crate) struct PendingStrk20 {
    origin: String,
    card: Strk20Card,
    pub(crate) waiters: Vec<Waiter>,
    work: Work,
}

#[derive(uniffi::Enum)]
pub enum DappStrk20Reply {
    Privacy {
        reply: PrivacyReply,
    },
    Send {
        reply: StepReply,
    },
    /// The person confirmed the private invoke's fee; `unix_ms` is the host's Unix time.
    ConfirmInvoke {
        unix_ms: u64,
    },
}

#[derive(uniffi::Enum)]
pub enum DappStrk20Step {
    Read {
        network: NetworkId,
        step: PrivacyStep,
    },
    Prepare {
        network: NetworkId,
        step: Strk20ProofStep,
    },
    Send {
        network: NetworkId,
        step: SendStep,
    },
    FeeReview {
        review: TransferReview,
    },
    Settled {
        replies: Vec<DappSettled>,
    },
    InvokeQuote {
        request: Strk20RelayRequest,
    },
    InvokeFeeReview {
        fee: Strk20InvokeFee,
    },
    /// POST at most once. The claim is durable and a lost reply has an unknown outcome.
    InvokeExecute {
        request: Strk20RelayRequest,
    },
    /// A relay handoff was recorded, but the transaction hash is unavailable.
    InvokeOutcomeUnknown {
        replies: Vec<DappSettled>,
    },
}

fn balances(entries: Vec<DisclosedBalance>) -> DappReply {
    result(&JsValue::Array(
        entries
            .into_iter()
            .map(|entry| {
                JsValue::Object(vec![
                    ("token".into(), JsValue::String(entry.token)),
                    ("balance".into(), JsValue::String(entry.balance)),
                ])
            })
            .collect(),
    ))
}

impl DappSession {
    pub(crate) fn request_strk20(
        &self,
        origin: &str,
        request: Strk20Request,
        request_id: u64,
    ) -> DappReply {
        // A presented multisig has no STRK20 lane, and its vault account is not served instead.
        if !self.can_admit(origin) || self.presents_multisig() {
            return refused();
        }
        let card = self.with_site(origin, NetworkId::Mainnet, false, |site, _| {
            Ok(site
                .granted()
                .zip(network_for_chain_id(site.chain_id))
                .map(|(account, network)| Strk20Card {
                    request,
                    account_id: account.id.clone(),
                    address: account.address.clone(),
                    network,
                    generation: self.wallet.lock_epoch.load(Ordering::SeqCst),
                    address_poisoning: false,
                }))
        });
        let Ok(Some(mut card)) = card else {
            return refused();
        };
        if let Strk20Request::Invoke(request) = &card.request {
            let Some(address) = felt::parse_non_zero(&card.address) else {
                return refused();
            };
            let Ok(trusted) = self.wallet.trusted_recipients(card.network) else {
                return refused();
            };
            let tokens = self.strk20_tokens(card.network);
            card.address_poisoning =
                private_invoke::poisoned(&request.actions, &address, &trusted, &tokens);
        }
        self.queue(origin, Card::Strk20(card), request_id, Shape::Strk20)
    }

    /// The tracked tokens the poisoning gate exempts a revoke on (`trustedTokens`).
    fn strk20_tokens(&self, network: NetworkId) -> Vec<TokenInfo> {
        token_infos(&trusted_tokens(&self.tokens, network))
    }

    fn strk20_authorized(&self, origin: &str, card: &Strk20Card, renew: bool) -> bool {
        self.with_site(origin, card.network, renew, |site, _| {
            Ok(site.granted().is_some_and(|account| {
                self.wallet.lock_epoch.load(Ordering::SeqCst) == card.generation
                    && account.id == card.account_id
                    && account.address == card.address
                    && site.chain_id == felt::canonical(&card.network.chain_id())
            }))
        })
        .unwrap_or(false)
    }

    fn advance_strk20_work(
        &self,
        flight: &mut PendingStrk20,
        reply: DappStrk20Reply,
    ) -> Result<DappStrk20Step, DappReply> {
        let network = flight.card.network;
        let spec = matches!(flight.card.request, Strk20Request::Register { spec: true });
        let now_ms = self.wallet.now().monotonic_ms;
        match (&mut flight.work, reply) {
            (Work::Invoke(plan), DappStrk20Reply::Privacy { reply }) => {
                invoke_step(plan.advance(&self.wallet, &flight.origin, reply), network)
            }
            (Work::Invoke(plan), DappStrk20Reply::ConfirmInvoke { unix_ms }) => {
                invoke_step(plan.confirm(&self.wallet, unix_ms), network)
            }
            (Work::Commitment(read), DappStrk20Reply::Privacy { reply }) => {
                match read
                    .advance(&self.wallet, &flight.origin, reply)
                    .ok_or_else(refused)?
                {
                    CommitmentStep::Request(step) => Ok(DappStrk20Step::Prepare {
                        network,
                        step: *step,
                    }),
                    CommitmentStep::Shared(commitment) => {
                        Err(result(&JsValue::String(felt::canonical(&commitment))))
                    }
                }
            }
            (Work::Read(plan), DappStrk20Reply::Privacy { mut reply }) => {
                match &mut reply {
                    PrivacyReply::Start { now_ms: at }
                    | PrivacyReply::Http { now_ms: at, .. }
                    | PrivacyReply::Rpc { now_ms: at, .. }
                    | PrivacyReply::TransportFailure { now_ms: at, .. }
                    | PrivacyReply::WaitElapsed { now_ms: at } => *at = now_ms,
                }
                match plan.advance_core(reply).map_err(|_| refused())? {
                    CorePrivacyStep::Disclosed { balances: entries } => {
                        if !self.strk20_authorized(&flight.origin, &flight.card, false) {
                            return Err(refused());
                        }
                        Err(balances(entries))
                    }
                    CorePrivacyStep::Failed { .. } | CorePrivacyStep::Finished { .. } => {
                        Err(refused())
                    }
                    step => Ok(DappStrk20Step::Read {
                        network,
                        step: step.into(),
                    }),
                }
            }
            (Work::Prove(plan), DappStrk20Reply::Privacy { reply }) => {
                // The spec `register` on a registered account is the extension's
                // `STRK20_ALREADY_REGISTERED` (another wallet's too): 114, where
                // `mc_strk20Register` keeps 163.
                let registered = |failure| match failure {
                    Strk20ProofError::AlreadyRegistered | Strk20ProofError::OtherWallet if spec => {
                        error(WalletRpcError::invalid_request_payload())
                    }
                    _ => refused(),
                };
                match plan.advance(reply).map_err(registered)? {
                    Strk20ProofStep::Review { mut plan, .. } => {
                        Arc::get_mut(&mut plan).ok_or_else(refused)?.dapp_origin =
                            Some(flight.origin.clone());
                        let step = advance_registration(&plan, network, StepReply::Start)?;
                        flight.work = Work::Send(plan);
                        Ok(step)
                    }
                    Strk20ProofStep::ShieldReview { .. } => Err(refused()),
                    step => Ok(DappStrk20Step::Prepare { network, step }),
                }
            }
            (Work::Send(plan), DappStrk20Reply::Send { reply }) => {
                advance_registration(plan, network, reply)
            }
            (_, reply) => {
                wipe(reply);
                Err(refused())
            }
        }
    }
}

fn invoke_step(step: Option<InvokeStep>, network: NetworkId) -> Result<DappStrk20Step, DappReply> {
    match step.ok_or_else(refused)? {
        InvokeStep::Proof(step) => Ok(DappStrk20Step::Prepare { network, step }),
        InvokeStep::Quote(request) => Ok(DappStrk20Step::InvokeQuote { request }),
        InvokeStep::Review(fee) => Ok(DappStrk20Step::InvokeFeeReview { fee }),
        InvokeStep::Execute(request) => Ok(DappStrk20Step::InvokeExecute { request }),
        InvokeStep::Submitted(hash) => Err(result(&invoke_result(&hash))),
    }
}

// A terminal outcome settles the original waiter, including a successful broadcast.
fn advance_registration(
    plan: &TransferPlan,
    network: NetworkId,
    reply: StepReply,
) -> Result<DappStrk20Step, DappReply> {
    let step = plan.advance(reply).map_err(|_| refused())?;
    match step {
        SendStep::Review => plan
            .current_review()
            .map(|review| DappStrk20Step::FeeReview { review })
            .ok_or_else(refused),
        SendStep::Broadcast { .. } => Err(plan
            .accepted_invoke()
            .map(|hash| result(&invoke_result(&hash)))
            .unwrap_or_else(refused)),
        SendStep::Failed { .. } | SendStep::Finished { .. } => Err(refused()),
        step => Ok(DappStrk20Step::Send { network, step }),
    }
}

fn wipe(reply: DappStrk20Reply) {
    if let DappStrk20Reply::Privacy {
        reply: PrivacyReply::Http { mut body, .. },
    } = reply
    {
        body.zeroize();
    }
}

fn finish(waiters: Vec<Waiter>, reply: DappReply) -> DappStrk20Step {
    DappStrk20Step::Settled {
        replies: settled(waiters, |_| reply.clone()),
    }
}

fn finish_advance(waiters: Vec<Waiter>, reply: DappReply, dispatched: bool) -> DappStrk20Step {
    if dispatched && !matches!(reply, DappReply::Result { .. }) {
        return DappStrk20Step::InvokeOutcomeUnknown {
            replies: settled(waiters, |_| reply.clone()),
        };
    }
    finish(waiters, reply)
}

#[uniffi::export]
impl DappSession {
    /// Approves the queued disclosure or registration. The page remains held through the fee review.
    pub fn approve_strk20(&self, approval_id: String, now_ms: f64) -> DappStrk20Step {
        let mut state = guard(&self.state);
        let Some((origin, Card::Strk20(card), waiters)) =
            self.claim_in(&mut state, &approval_id, |card| {
                matches!(card, Card::Strk20(_))
            })
        else {
            return finish(Vec::new(), refused());
        };
        self.record_seen(&origin, now_ms);
        if state.strk20.len() >= crate::dapp::DAPP_QUEUE_LIMITS.max_pending
            || !self.strk20_authorized(&origin, &card, true)
        {
            return finish(waiters, refused());
        }
        let work = match &card.request {
            Strk20Request::Invoke(request) if !card.address_poisoning => PrivateInvoke::new(
                &self.wallet,
                &card.account_id,
                &origin,
                request.clone(),
                self.strk20_tokens(card.network),
            )
            .map(|plan| Work::Invoke(Box::new(plan))),
            Strk20Request::Invoke(_) => None,
            Strk20Request::Register { .. } => self
                .wallet
                .clone()
                .prepare_strk20_registration(card.account_id.clone())
                .ok()
                .and_then(|mut plan| {
                    Arc::get_mut(&mut plan)?.dapp_origin = Some(origin.clone());
                    Some(Work::Prove(plan))
                }),
            Strk20Request::ShadowCommitment { label, nonce } => CommitmentRead::new(
                &self.wallet,
                &card.account_id,
                &origin,
                label.clone(),
                *nonce,
            )
            .map(|read| Work::Commitment(Box::new(read))),
            Strk20Request::Balances(tokens) => self
                .wallet
                .prepare_privacy_disclosure(card.account_id.clone(), Some(tokens.clone()), None)
                .ok()
                .and_then(|mut plan| {
                    Arc::get_mut(&mut plan)?.dapp_origin = Some(origin.clone());
                    Some(Work::Read(plan))
                }),
        };
        let Some(work) = work.filter(|_| self.strk20_authorized(&origin, &card, false)) else {
            return finish(waiters, refused());
        };
        let mut flight = PendingStrk20 {
            origin,
            card,
            waiters,
            work,
        };
        let reply = DappStrk20Reply::Privacy {
            reply: PrivacyReply::Start {
                now_ms: self.wallet.now().monotonic_ms,
            },
        };
        match self.advance_strk20_work(&mut flight, reply) {
            Ok(step) => {
                state.strk20.insert(approval_id, flight);
                step
            }
            Err(reply) => finish(flight.waiters, reply),
        }
    }

    /// Advances the approved flow. Confirm registration through `Send::Confirm` after
    /// `FeeReview`, and a private invoke through `ConfirmInvoke` after `InvokeFeeReview`.
    pub fn advance_strk20(&self, approval_id: String, reply: DappStrk20Reply) -> DappStrk20Step {
        let mut state = guard(&self.state);
        let Some(mut flight) = state.strk20.remove(&approval_id) else {
            wipe(reply);
            return finish(Vec::new(), refused());
        };
        let dispatched = matches!(&flight.work, Work::Invoke(plan) if plan.dispatched());
        if !self.strk20_authorized(&flight.origin, &flight.card, false) {
            wipe(reply);
            return finish_advance(flight.waiters, refused(), dispatched);
        }
        match self.advance_strk20_work(&mut flight, reply) {
            Ok(step) => {
                state.strk20.insert(approval_id, flight);
                step
            }
            Err(reply) => finish_advance(flight.waiters, reply, dispatched),
        }
    }

    /// Dismisses an approved flow or its fee review.
    pub fn cancel_strk20(&self, approval_id: String) -> DappStrk20Step {
        let Some(flight) = guard(&self.state).strk20.remove(&approval_id) else {
            return finish(Vec::new(), refused());
        };
        let reply = match &flight.work {
            Work::Send(plan) if plan.signatures_made() > 0 => refused(),
            Work::Invoke(plan) if plan.dispatched() => {
                return finish_advance(flight.waiters, refused(), true);
            }
            _ => error(WalletRpcError::user_refused_op()),
        };
        finish(flight.waiters, reply)
    }
}
