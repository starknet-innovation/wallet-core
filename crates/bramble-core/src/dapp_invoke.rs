//! `wallet_addInvokeTransaction` for `DappSession`: a site's call batch, reviewed as the wallet's
//! own batches are and submitted only through a `TransferPlan` the person confirms. The
//! extension's `handleAddInvokeTransaction` and `queueInvokeApproval` (`background/provider/
//! provider-ops.ts`), and its execution at approval (`approvals/approval-invoke-execution.ts`,
//! `provider/held-invoke-submit.ts`).
//!
//! Gate order at request: the blocklist and queue room, then the lock and the granted active
//! account (a site that holds a grant elsewhere is also shown a connect card, as
//! `promptReconnectForStaleGrant` does), an account this wallet signs with, the batch's bounds
//! and the self-call refusal (`invoke::check`), then the unrefused review
//! (`verify_calls_for_card`: the calls' summaries and flags). A poisoned payee, or a grant's
//! poisoned spender or operator, is flagged on the card (`address-poisoning`, each with its own
//! sentence), not refused: an instant refusal would tell the site which addresses the person has
//! paid (Sherlock 140).
//!
//! Approving a card (`approve_invoke`) re-checks the site, the lock and the account, reviews the
//! batch again with `Invoke::reviewed` (which now refuses a poisoned payee or spender) and hands
//! the host the
//! plan: fee review, the person's confirm, signature (a Ledger account's on its device) and
//! submission, as every other batch runs. The page is answered by `settle_invoke` once the plan
//! has moved on: `{ transaction_hash }` when the node accepted the invoke, UNKNOWN_ERROR when the
//! node refused it (its fee estimate at submit, before anything is signed, included; audit A12)
//! or the plan closed after signing, USER_REFUSED_OP when it closed before anything was signed
//! otherwise. Every refusal is UNKNOWN_ERROR (163), as the extension's strings map.

use std::sync::Arc;

use starknet_wallet_core::dapp::invoke::invoke_result;
use starknet_wallet_core::dapp::{Site, WalletRpcError};
use starknet_wallet_core::send::calls::Call;
use starknet_wallet_core::send::invoke::{batch_flags, check, verify_calls_for_card, Invoke};
use starknet_wallet_core::send::plan::Kind;
use starknet_wallet_core::send::u256::U256;

use crate::allowances::{ranking, trusted_tokens};
use crate::dapp_cards::DappCard;
use crate::dapp_chain::refused;
use crate::dapp_multisig_invoke::PROPOSAL_SAVED;
use crate::dapp_multisig_sign::CHANGED;
use crate::dapp_session::{
    error, result, settled, Card, DappReply, DappSession, DappSettled, Shape, Waiter,
};
use crate::multisig_rpc::MultisigAuthorityRead;
use crate::multisig_tx::MultisigProposal;
use crate::networks::NetworkId;
use crate::send::gasless_sign::GaslessRun;
use crate::send::plan::{TransferPlan, SEND_POLICY};
use crate::send::types::RiskFlag;
use crate::send::wallet_ext::{PlanAccount, Use};
use crate::wallet::guard;
use crate::{felt, CoreError};

/// An invoke card: the account it was reviewed for, the calls as the page sent them, and their
/// review.
pub(crate) struct InvokeCard {
    pub(crate) account_id: String,
    pub(crate) address: String,
    pub(crate) network: NetworkId,
    pub(crate) calls: Vec<Call>,
    pub(crate) summaries: Vec<String>,
    pub(crate) flags: Vec<RiskFlag>,
    /// A presented multisig's stored threshold when the card was queued (`reviewedThreshold`);
    /// `None` for a vault account.
    pub(crate) multisig_threshold: Option<u32>,
}

impl InvokeCard {
    pub(crate) fn card(&self) -> DappCard {
        DappCard::Invoke {
            account_id: self.account_id.clone(),
            address: self.address.clone(),
            network: self.network,
            call_summaries: self.summaries.clone(),
            flags: self.flags.clone(),
            multisig_threshold: self.multisig_threshold,
        }
    }
}

/// What an approved invoke card is running.
pub(crate) enum Work {
    /// The plan that submits it (a vault account's batch, or a threshold-1 multisig's).
    Plan(Arc<TransferPlan>),
    /// A higher-threshold multisig's card, waiting on its authority read (`propose_invoke`).
    Read {
        origin: String,
        card: Box<InvokeCard>,
    },
    /// The proposal that freezes and stores a higher-threshold multisig's batch.
    Proposal(Arc<MultisigProposal>),
}

/// An approved invoke card whose work the host is running, with the requests waiting on it.
pub(crate) struct InFlight {
    pub(crate) waiters: Vec<Waiter>,
    pub(crate) work: Work,
}

impl InFlight {
    /// Closes the work, for a page that has gone: nothing more is signed or stored for it.
    pub(crate) fn close(&self) {
        match &self.work {
            Work::Plan(plan) => plan.close(),
            Work::Proposal(proposal) => proposal.close(),
            Work::Read { .. } => {}
        }
    }
}

/// What approving an invoke card gives the host: the plan to run, or the pages' answers when the
/// approval was refused. A presented multisig above threshold 1 (`dapp_multisig_invoke`) first
/// asks for its authority read, then (`propose_invoke`) hands over the proposal that stores it.
#[derive(uniffi::Enum)]
pub enum DappInvokeStart {
    Plan {
        plan: Arc<TransferPlan>,
    },
    Settled {
        settled: Vec<DappSettled>,
    },
    /// Drive `read` to its end (`next_request`, `accept_response`), then call `propose_invoke`.
    MultisigRead {
        read: Arc<MultisigAuthorityRead>,
    },
    /// Run `proposal` (`advance` from `Start`); nothing it does is signed or broadcast. Once it
    /// is `Proposed`, `signer_account_id` (the member this wallet holds, if any) may co-sign the
    /// stored intent as any intent is co-signed.
    MultisigProposal {
        proposal: Arc<MultisigProposal>,
        signer_account_id: Option<String>,
    },
}

/// The granted active account's id, or the refusal; a site that holds a grant on another
/// account is shown a connect card (`granted_elsewhere`).
fn granted_account(site: &Site<'_>) -> Result<String, bool> {
    if let Some(account) = site.granted() {
        return Ok(account.id.clone());
    }
    let elsewhere = !site.blocked
        && site.unlocked.is_some_and(|unlocked| {
            unlocked
                .grants
                .iter()
                .any(|grant| grant.origin == site.origin && !grant.account_ids.is_empty())
        });
    Err(elsewhere)
}

impl DappSession {
    /// `handleAddInvokeTransaction`: a card for the granted account, or the refusal.
    pub(crate) fn request_invoke(
        &self,
        origin: &str,
        calls: &[Call],
        request_id: u64,
    ) -> Result<DappReply, CoreError> {
        if self.blocked(origin) || !self.can_admit(origin) {
            return Ok(refused());
        }
        if let Some(reply) = self.multisig_invoke(origin, calls, request_id) {
            return Ok(reply);
        }
        // The shown network answers nothing here: only an unlocked session queues an invoke.
        let granted = self.with_site(origin, NetworkId::Mainnet, false, |site, _| {
            Ok(granted_account(site))
        })?;
        let account_id = match granted {
            Ok(account_id) => account_id,
            Err(elsewhere) => {
                if elsewhere {
                    self.queue_reconnect(origin);
                }
                return Ok(refused());
            }
        };
        let Ok(acting) = self.wallet.plan_account_for(&account_id, Use::Sign) else {
            return Ok(refused());
        };
        let Some(card) = self.review_card(&acting, calls) else {
            return Ok(refused());
        };
        Ok(self.queue(origin, Card::Invoke(card), request_id, Shape::Invoke))
    }

    /// `queueInvokeApproval`'s review: the bounds and self-call refusal, then the summaries and
    /// flags with nothing refused.
    fn review_card(&self, acting: &PlanAccount, calls: &[Call]) -> Option<InvokeCard> {
        let account = &acting.account;
        check(&account.address, calls, &SEND_POLICY).ok()?;
        let inputs = self.review_inputs_for(acting.network)?;
        let reviewed =
            verify_calls_for_card(acting.network, &account.address, calls, &inputs.context());
        Some(InvokeCard {
            account_id: acting.account_id.clone(),
            address: felt::canonical(&account.address),
            network: acting.network,
            calls: calls.to_vec(),
            flags: batch_flags(&reviewed)
                .into_iter()
                .map(RiskFlag::from)
                .collect(),
            summaries: reviewed.into_iter().map(|call| call.summary).collect(),
            multisig_threshold: None,
        })
    }

    /// The approved card's plan: the site, lock and account checked again, and the batch
    /// reviewed again with every refusal.
    fn invoke_plan(
        &self,
        origin: &str,
        card: InvokeCard,
        fee_balance: Option<&str>,
    ) -> Option<Arc<TransferPlan>> {
        let current = self.with_site(origin, card.network, true, |site, _| {
            Ok(granted_account(site).ok())
        });
        if current.ok()?.as_deref() != Some(card.account_id.as_str()) {
            return None;
        }
        let acting = self
            .wallet
            .plan_account_for(&card.account_id, Use::Sign)
            .ok()?;
        let inputs = self.review_inputs_for(acting.network)?;
        let mut invoke =
            Invoke::reviewed(&acting.account, card.calls, &SEND_POLICY, &inputs.context())
                .ok()?
                .with_dapp_origin(origin);
        if let Some(balance) = fee_balance.and_then(U256::from_decimal) {
            invoke = invoke.with_fee_balance(balance);
        }
        let ranked = ranking(&trusted_tokens(&self.tokens, acting.network));
        Some(TransferPlan::for_site(
            &self.wallet,
            acting,
            Kind::Invoke(Box::new(invoke)),
            origin,
            ranked,
        ))
    }
}

#[uniffi::export]
impl DappSession {
    /// The person approved `approval_id`'s invoke card: the plan to run (`advance` from `Start`,
    /// show its review, `Confirm`), with `fee_balance` the account's STRK in base units as the
    /// host last read it (`None` is unknown). Once the plan has moved (after each step the host
    /// handles), `settle_invoke` answers the page. Refused, the pages are answered at once
    /// (UNKNOWN_ERROR). A card already settled or expired answers nothing. Renews. `now_ms` is
    /// the host's wall clock, for the site's first-seen record.
    pub fn approve_invoke(
        &self,
        approval_id: String,
        fee_balance: Option<String>,
        now_ms: f64,
    ) -> DappInvokeStart {
        let Some((origin, Card::Invoke(card), waiters)) =
            self.claim(&approval_id, |card| matches!(card, Card::Invoke(_)))
        else {
            return DappInvokeStart::Settled {
                settled: Vec::new(),
            };
        };
        self.record_seen(&origin, now_ms);
        if card.multisig_threshold.is_some() {
            return self.approve_multisig_invoke(
                approval_id,
                origin,
                card,
                waiters,
                fee_balance.as_deref(),
            );
        }
        let plan = (!self.blocked(&origin))
            .then(|| self.invoke_plan(&origin, card, fee_balance.as_deref()))
            .flatten();
        let Some(plan) = plan else {
            return DappInvokeStart::Settled {
                settled: settled(waiters, |_| refused()),
            };
        };
        guard(&self.state).in_flight.insert(
            approval_id,
            InFlight {
                waiters,
                work: Work::Plan(plan.clone()),
            },
        );
        DappInvokeStart::Plan { plan }
    }

    /// Answers the pages waiting on `approval_id`'s plan once it has moved on: the transaction
    /// hash once the node accepted it (or the gasless relay did, when the person chose to pay the
    /// fee in another token through `TransferPlan::gasless_offers`; a refused or lost gasless send
    /// is UNKNOWN_ERROR, never paid in STRK instead), UNKNOWN_ERROR if the node refused it (`NodeError`, as the
    /// extension's execution error maps), the site's grant went before it signed (`for_site`), or
    /// it closed after signing, USER_REFUSED_OP if it
    /// closed with nothing signed otherwise (the person backed out of the review, or a lock
    /// voided it). Nothing while the plan is still running, or for an id with no plan.
    pub fn settle_invoke(&self, approval_id: String) -> Vec<DappSettled> {
        let mut state = guard(&self.state);
        let Some(flight) = state.in_flight.get(&approval_id) else {
            return Vec::new();
        };
        let reply = match &flight.work {
            // One read of the plan and its gasless run (`end_state`): a choice taken meanwhile is
            // never mistaken for the person's cancel.
            Work::Plan(plan) => {
                let end = plan.end_state();
                match end.run {
                    GaslessRun::Submitted(hash) => result(&invoke_result(&hash)),
                    GaslessRun::Running => return Vec::new(),
                    // Refused, lost or cancelled: never paid in STRK (`applyGaslessInvoke`).
                    GaslessRun::Ended => refused(),
                    GaslessRun::Idle => match end.accepted {
                        Some(hash) => result(&invoke_result(&hash)),
                        None if !end.closed => return Vec::new(),
                        None if end.multisig_changed => {
                            error(WalletRpcError::unknown_saying(CHANGED))
                        }
                        // The site's grant went before the signature (`resolveOriginAccount`'s
                        // "origin not connected"): an execution error, not the person's cancel.
                        None if plan.grant_lost() => refused(),
                        // The node refused it (its estimate at submit, say): not a cancel.
                        None if end.node_refused => refused(),
                        None if end.signatures == 0 => error(WalletRpcError::user_refused_op()),
                        None => refused(),
                    },
                }
            }
            Work::Read { .. } => return Vec::new(),
            Work::Proposal(proposal) => match proposal.intent() {
                Some(_) => error(WalletRpcError::unknown_saying(PROPOSAL_SAVED)),
                None if !proposal.is_closed() => return Vec::new(),
                None => refused(),
            },
        };
        let Some(flight) = state.in_flight.remove(&approval_id) else {
            return Vec::new();
        };
        settled(flight.waiters, |_| reply.clone())
    }
}
