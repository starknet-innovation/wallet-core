//! `wallet_addInvokeTransaction` for a presented Argent multisig (the extension's
//! `provider/multisig-dapp-invoke.ts`, `multisig-dapp-budget.ts`, and the threshold-1 submit of
//! `platform/starknet/rpc/multisig-dapp-invoke.ts`).
//!
//! At request, in the extension's order (`maybeQueueMultisigInvoke`): the grant (its loss, or a
//! lock, is UNKNOWN_ERROR, and the vault account behind the multisig is never served instead),
//! the stored signers (`SIGNERS_UNAVAILABLE`; the extension queues a card that its approval then
//! refuses with the same sentence), a higher threshold's intent budget
//! (`frozenMultisigProposalRefusal`), the batch's bounds and self-call refusal, then the card's
//! review with the multisig as sender. The card carries the stored threshold.
//!
//! At approval, every queue check runs again (the site, the grant, the presentation, the stored
//! threshold still the reviewed one, else `CHANGED`), and the batch is reviewed again with every
//! refusal (`Invoke::reviewed`: a poisoned payee or spender now refuses). Then:
//!
//! - Threshold 1 (`submitThresholdOne`): the plan every batch runs (`TransferPlan`), as the
//!   multisig (`Authorization::ArgentMultisig`) signed by this wallet's member, its device for a
//!   Ledger member. The plan proves the chain, reads the class, a threshold of exactly 1 and the
//!   member among the signers at one accepted block, estimates with the multisig's query
//!   signature, shows its fee for the person's confirm, and reads all of it again before the
//!   member signs under the reviewed fee. The page is answered by `settle_invoke` as any batch.
//!   No member held: `SIGNER_MISSING`, before any plan.
//! - A higher threshold (`saveProposal`): the host first makes the multisig's authority read
//!   (`DappInvokeStart::MultisigRead`), which must still hold the stored signers (`CHANGED`,
//!   `CLASS`, `SIGNERS_UNAVAILABLE`); then `propose_invoke` hands it the proposal the wallet's
//!   own proposals run (`WalletCore::proposal_for`): chain, nonce and one validated estimate
//!   freeze the transaction, every stale version of the calls is looked up (one already on chain
//!   refuses it), and the collecting intent is stored under this wallet's review of the calls.
//!   Nothing is signed and nothing is broadcast. Once it is stored the page is told
//!   `PROPOSAL_SAVED`, as the extension tells it. The member this wallet holds, if any, adds its
//!   signature through the co-signing every intent uses (`sign_multisig_intent`, or
//!   `sign_multisig_intent_on_device` for a Ledger member), which reads the chain's signers and
//!   nonce again first.
//!
//! Every refusal is code 163, with the extension's sentence where it has one.

use std::sync::Arc;

use starknet_wallet_core::accounts::multisig::signer_guid;
use starknet_wallet_core::dapp::WalletRpcError;
use starknet_wallet_core::js::felt::same_felt;
use starknet_wallet_core::send::calls::Call;
use starknet_wallet_core::send::invoke::{batch_flags, check, verify_calls_for_card, Invoke};
use starknet_wallet_core::send::multisig_invoke::{
    MultisigCall, MAX_CALLS, MAX_CALL_CALLDATA_FELTS, MAX_TOTAL_CALLDATA_FELTS,
};
use starknet_wallet_core::send::plan::{Account, Authorization, Kind, Plan};
use starknet_wallet_core::send::u256::U256;
use starknet_wallet_core::Felt;

use crate::allowances::{ranking, trusted_tokens};
use crate::argent_multisig::ArgentMultisigConfig;
use crate::dapp_cards::settled;
use crate::dapp_invoke::{DappInvokeStart, InFlight, InvokeCard, Work};
use crate::dapp_multisig::presented;
use crate::dapp_multisig_sign::{granted, live_refusal, member, saying, CHANGED};
use crate::dapp_multisig_sign::{SIGNERS_UNAVAILABLE, SIGNER_MISSING};
use crate::dapp_session::{error, Card, DappReply, DappSession, Shape, Waiter};
use crate::multisig_rpc::MultisigAuthorityRead;
use crate::multisig_store::Record;
use crate::networks::NetworkId;
use crate::send::plan::{TransferPlan, SEND_POLICY};
use crate::send::types::RiskFlag;
use crate::send::wallet_ext::Use;
use crate::wallet::guard;
use crate::{felt, multisig_constants};

/// What the page is told once a higher threshold's proposal is stored (`MULTISIG_PROPOSAL_SAVED`).
pub(crate) const PROPOSAL_SAVED: &str = "Multisig proposal saved. It was not submitted.";
/// `MULTISIG_PROPOSAL_CALL_LIMIT`.
const PROPOSAL_CALL_LIMIT: &str =
    "This multisig can't propose more than 16 calls in one transaction.";
/// `MULTISIG_PROPOSAL_CALLDATA_LIMIT`.
const PROPOSAL_CALLDATA_LIMIT: &str =
    "This multisig can't propose that much calldata in one transaction.";

/// `frozenMultisigProposalRefusal`: a higher threshold freezes the calls into an intent, which
/// cannot hold more than `ARGENT_MULTISIG_INVOKE_LIMITS`. Counts calls and calldata only.
fn proposal_refusal(calls: &[Call]) -> Option<&'static str> {
    if calls.len() > MAX_CALLS {
        return Some(PROPOSAL_CALL_LIMIT);
    }
    let mut total = 0;
    for call in calls {
        total += call.calldata.len();
        if call.calldata.len() > MAX_CALL_CALLDATA_FELTS || total > MAX_TOTAL_CALLDATA_FELTS {
            return Some(PROPOSAL_CALLDATA_LIMIT);
        }
    }
    None
}

/// The multisig as the plan's account: signed by `member_key`, its estimate's query signature
/// over the first signer in GUID order (`argentQueryAccount`), never deployed by an invoke.
fn multisig_account(
    network: NetworkId,
    record: &Record,
    config: &ArgentMultisigConfig,
    member_key: Felt,
) -> Option<Account> {
    let mut signers = config
        .signer_public_keys
        .iter()
        .map(|key| {
            let key = felt::parse(key)?;
            Some((signer_guid(&key).ok()?, key))
        })
        .collect::<Option<Vec<_>>>()?;
    signers.sort();
    Some(Account {
        network,
        address: felt::parse_non_zero(&record.address)?,
        public_key: member_key,
        authorization: Authorization::ArgentMultisig {
            class_hash: multisig_constants::argent_multisig_class().hash(),
            query_signer: signers.first()?.1,
        },
        deployment: None,
    })
}

/// The frozen form of a reviewed call.
fn frozen(call: &Call) -> MultisigCall {
    MultisigCall {
        calldata: call.calldata.iter().map(felt::canonical).collect(),
        contract_address: felt::canonical(&call.contract_address),
        entrypoint: call.entrypoint.clone(),
    }
}

/// The multisig an approved card may still act for, its stored configuration, and the member
/// this wallet holds for it.
struct Gated {
    record: Record,
    config: ArgentMultisigConfig,
    member: Option<String>,
}

fn unknown() -> WalletRpcError {
    WalletRpcError::unknown_error()
}

impl DappSession {
    /// A presented multisig's answer to `wallet_addInvokeTransaction`: its card or the refusal;
    /// `None` when no multisig is presented, leaving the single-signer lane to run.
    pub(crate) fn multisig_invoke(
        &self,
        origin: &str,
        calls: &[Call],
        request_id: u64,
    ) -> Option<DappReply> {
        let dir = self.wallet.data_dir();
        let gated = self.with_site(origin, NetworkId::Mainnet, false, |site, session| {
            let Some(multisig) = session.and_then(|session| presented(dir, session)) else {
                return Ok(None);
            };
            let granted =
                granted(site, &multisig).map(|(record, network)| (record.clone(), network));
            Ok(Some(granted.ok()))
        });
        let (record, network) = match gated {
            Ok(None) => return None,
            Ok(Some(Some(granted))) => granted,
            Ok(Some(None)) | Err(_) => return Some(error(unknown())),
        };
        Some(match self.multisig_card(&record, network, calls) {
            Ok(card) => self.queue(origin, Card::Invoke(card), request_id, Shape::Invoke),
            Err(refusal) => error(refusal),
        })
    }

    /// `queueMultisigDappInvoke`'s checks and review.
    fn multisig_card(
        &self,
        record: &Record,
        network: NetworkId,
        calls: &[Call],
    ) -> Result<InvokeCard, WalletRpcError> {
        let threshold = record
            .current_config
            .as_ref()
            .map(|config| config.threshold)
            .ok_or_else(|| saying(SIGNERS_UNAVAILABLE))?;
        if let Some(message) = (threshold > 1).then(|| proposal_refusal(calls)).flatten() {
            return Err(saying(message));
        }
        let address = felt::parse_non_zero(&record.address).ok_or_else(unknown)?;
        check(&address, calls, &SEND_POLICY).map_err(|_| unknown())?;
        let inputs = self.review_inputs_for(network).ok_or_else(unknown)?;
        let reviewed = verify_calls_for_card(network, &address, calls, &inputs.context());
        Ok(InvokeCard {
            account_id: record.id.clone(),
            address: felt::canonical(&address),
            network,
            calls: calls.to_vec(),
            flags: batch_flags(&reviewed)
                .into_iter()
                .map(RiskFlag::from)
                .collect(),
            summaries: reviewed.into_iter().map(|call| call.summary).collect(),
            multisig_threshold: Some(threshold),
        })
    }

    /// The approved card's multisig, if every queue check still holds under one session hold.
    fn gate(&self, origin: &str, card: &InvokeCard) -> Result<Gated, WalletRpcError> {
        let dir = self.wallet.data_dir();
        let gated = self.with_site(origin, card.network, true, |site, session| {
            let session = session.ok_or(crate::CoreError::Locked)?;
            let multisig = presented(dir, session).ok_or(crate::CoreError::Locked)?;
            Ok(granted(site, &multisig).and_then(|(record, network)| {
                if site.blocked || record.id != card.account_id || network != card.network {
                    return Err(unknown());
                }
                let config = record
                    .current_config
                    .as_ref()
                    .ok_or_else(|| saying(SIGNERS_UNAVAILABLE))?;
                if Some(config.threshold) != card.multisig_threshold {
                    return Err(saying(CHANGED));
                }
                let keys = &config.signer_public_keys;
                Ok(Gated {
                    member: member(&session.payload, keys, &record.network_id)
                        .map(|member| member.id.clone()),
                    config: ArgentMultisigConfig {
                        threshold: config.threshold,
                        signer_public_keys: keys.clone(),
                    },
                    record: record.clone(),
                })
            }))
        });
        gated.unwrap_or_else(|_| Err(unknown()))
    }

    /// `Invoke::reviewed` for the multisig: the batch reviewed again, refusing a poisoned payee.
    fn reviewed(&self, account: &Account, card: &InvokeCard) -> Option<Invoke> {
        let inputs = self.review_inputs_for(card.network)?;
        Invoke::reviewed(account, card.calls.clone(), &SEND_POLICY, &inputs.context()).ok()
    }

    /// `executeMultisigDappInvoke`: the threshold-1 plan, or the higher threshold's read.
    pub(crate) fn approve_multisig_invoke(
        &self,
        approval_id: String,
        origin: String,
        card: InvokeCard,
        waiters: Vec<Waiter>,
        fee_balance: Option<&str>,
    ) -> DappInvokeStart {
        let started = self.gate(&origin, &card).and_then(|gated| {
            if gated.config.threshold == 1 {
                let plan = self.threshold_one(&origin, &card, gated, fee_balance)?;
                Ok((
                    DappInvokeStart::Plan { plan: plan.clone() },
                    Work::Plan(plan),
                ))
            } else {
                let account =
                    multisig_account(card.network, &gated.record, &gated.config, Felt::ZERO);
                account
                    .and_then(|account| self.reviewed(&account, &card))
                    .ok_or_else(unknown)?;
                let read = MultisigAuthorityRead::start(card.network, &gated.record.address)
                    .map(Arc::new)
                    .map_err(|_| unknown())?;
                let start = DappInvokeStart::MultisigRead { read };
                let card = Box::new(card);
                Ok((
                    start,
                    Work::Read {
                        origin: origin.clone(),
                        card,
                    },
                ))
            }
        });
        let (start, work) = match started {
            Ok(started) => started,
            Err(refusal) => {
                return DappInvokeStart::Settled {
                    settled: settled(waiters, |_| error(refusal.clone())),
                }
            }
        };
        guard(&self.state)
            .in_flight
            .insert(approval_id, InFlight { waiters, work });
        start
    }

    /// `submitThresholdOne`: the plan that submits the batch as the multisig, signed by the
    /// member this wallet holds.
    fn threshold_one(
        &self,
        origin: &str,
        card: &InvokeCard,
        gated: Gated,
        fee_balance: Option<&str>,
    ) -> Result<Arc<TransferPlan>, WalletRpcError> {
        let member_id = gated.member.ok_or_else(|| saying(SIGNER_MISSING))?;
        let acting = self
            .wallet
            .plan_account_for(&member_id, Use::Sign)
            .ok()
            .filter(|acting| acting.network == card.network)
            .ok_or_else(|| saying(SIGNER_MISSING))?;
        let account = multisig_account(
            card.network,
            &gated.record,
            &gated.config,
            acting.account.public_key,
        )
        .ok_or_else(unknown)?;
        let mut invoke = self
            .reviewed(&account, card)
            .ok_or_else(unknown)?
            .with_dapp_origin(origin);
        if let Some(balance) = fee_balance.and_then(U256::from_decimal) {
            invoke = invoke.with_fee_balance(balance);
        }
        let ranked = ranking(&trusted_tokens(&self.tokens, card.network));
        let plan = Plan::new(account, Kind::Invoke(Box::new(invoke)), SEND_POLICY);
        Ok(TransferPlan::for_multisig(
            &self.wallet,
            acting,
            plan,
            gated.record.id,
            origin,
            ranked,
        ))
    }
}

#[uniffi::export]
impl DappSession {
    /// A higher-threshold multisig card after `approve_invoke` returned `MultisigRead`: `read` is
    /// that read, driven to its end. Its signers must still be the stored ones; then the proposal
    /// to run (`advance` from `Start` until `Proposed`), and the member this wallet holds for the
    /// multisig, if any, to co-sign the stored intent with afterwards (`multisig_intent_read`,
    /// then `sign_multisig_intent`, or `sign_multisig_intent_on_device` for a Ledger member).
    /// `settle_invoke` answers the page once the proposal has moved on: `PROPOSAL_SAVED` (code
    /// 163) once stored, UNKNOWN_ERROR if it ended without storing. Refused, the pages are
    /// answered at once. An approval not waiting on a read answers nothing. Renews.
    pub fn propose_invoke(
        &self,
        approval_id: String,
        read: Arc<MultisigAuthorityRead>,
    ) -> DappInvokeStart {
        let pending = {
            let mut state = guard(&self.state);
            match state.in_flight.remove(&approval_id) {
                Some(InFlight {
                    waiters,
                    work: Work::Read { origin, card },
                }) => Some((waiters, origin, card)),
                Some(other) => {
                    state.in_flight.insert(approval_id.clone(), other);
                    None
                }
                None => None,
            }
        };
        let Some((waiters, origin, card)) = pending else {
            return DappInvokeStart::Settled {
                settled: Vec::new(),
            };
        };
        let proposed = self.gate(&origin, &card).and_then(|gated| {
            if !same_felt(&read.address(), &gated.record.address) || read.network() != card.network
            {
                return Err(unknown());
            }
            if let Some(refusal) = live_refusal(read.status(), read.authority(), &gated.record) {
                return Err(refusal);
            }
            let calls: Vec<MultisigCall> = card.calls.iter().map(frozen).collect();
            let proposal = self
                .wallet
                .proposal_for(&read, |_, _| Ok(calls), &self.tokens, true)
                .map_err(|_| unknown())?;
            Ok((proposal, gated.member))
        });
        match proposed {
            Ok((proposal, signer_account_id)) => {
                guard(&self.state).in_flight.insert(
                    approval_id,
                    InFlight {
                        waiters,
                        work: Work::Proposal(proposal.clone()),
                    },
                );
                DappInvokeStart::MultisigProposal {
                    proposal,
                    signer_account_id,
                }
            }
            Err(refusal) => DappInvokeStart::Settled {
                settled: settled(waiters, |_| error(refusal.clone())),
            },
        }
    }
}
