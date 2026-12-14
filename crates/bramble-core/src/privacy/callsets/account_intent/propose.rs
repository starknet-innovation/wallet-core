//! Freeze the account transaction over a local proof after a bounded pool fee read.

use super::*;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, Weak};

use wallet_core::accounts::multisig::ArgentMultisigConfig;
use wallet_core::privacy::proof::ReviewedAction;
use wallet_core::privacy::{judge_pool_fee, pool_fee_request, FeeAnswer};
use wallet_core::send::calls::{erc20_approve, Call};
use wallet_core::send::multisig_intent::ConfigSnapshot;
use wallet_core::send::multisig_invoke::MultisigCall;
use wallet_core::send::multisig_invoke_plan::ProposePlan;
use wallet_core::send::proof_relay::FeeWithdrawal;
use wallet_core::send::u256::U256;

use crate::multisig_rpc::MultisigAuthorityRead;
use crate::multisig_tx::{MultisigCallReview, MultisigProposal, MultisigTxStep};
use crate::multisig_tx_ops::class;
use crate::send::types::{RpcPurpose, SendError, StepReply};

const FEE_ID: u64 = 1 << 40;

enum Stage {
    Start,
    Fee,
    Proposal { plan: Arc<MultisigProposal> },
    Closed,
}

#[derive(uniffi::Object)]
pub struct Strk20AccountProposal {
    wallet: Weak<WalletCore>,
    generation: u64,
    record: Record,
    route: Route,
    snapshot: ConfigSnapshot,
    config: ArgentMultisigConfig,
    proved: CallAndProof,
    deposit: Option<FeeWithdrawal>,
    stage: Mutex<Stage>,
}

#[uniffi::export]
impl WalletCore {
    /// Opens the transaction approval for a locally judged multisig registration or shield.
    pub fn propose_multisig_strk20_account(
        self: Arc<Self>,
        callset_id: String,
        read: Arc<MultisigAuthorityRead>,
    ) -> Result<Arc<Strk20AccountProposal>, CoreError> {
        let now_reading = self.now();
        let _file = maturity::lock_file();
        self.with_session(false, |session| {
            let store = Store::load(self.data_dir())?;
            let row = store.get(&callset_id)?;
            let auth = &row.authorization;
            self.require_strk20(auth.request.kind.into())?;
            let record = self.multisig_record(&auth.account_id)?;
            let route = route_for(&record)?;
            let authority =
                crate::privacy::callsets::live_authority(&self, &read, &record, &now_reading)?;
            let key = crate::privacy::multisig_key::callset_key(&record, &route, &session.payload)
                .ok_or_else(|| refused("multisig viewing key unavailable"))?;
            let (reviewed, _) = auth.review(&record, &route, &authority, &key)?;
            let proved = match row.held.as_ref().filter(|held| held.proved) {
                Some(held) => {
                    proof_record::load(self.data_dir(), auth, &route, held.proving_block)?
                }
                None => None,
            }
            .ok_or_else(|| refused("multisig proof is unavailable on this device"))?;
            let key = felt::parse_canonical_non_zero(&wallet_core::stark_public_key(&key)?)
                .ok_or_else(invalid)?;
            let account = felt::parse_canonical_non_zero(&record.address).ok_or_else(invalid)?;
            let effects =
                account_proof_effects(&proved.call.calldata, account, key).ok_or_else(invalid)?;
            let matches = match (reviewed, effects.registers, effects.deposit) {
                (ReviewedAction::Register, true, None) => true,
                (
                    ReviewedAction::Deposit {
                        token,
                        amount,
                        recipient: None,
                    },
                    false,
                    Some(deposit),
                ) => deposit.token == token && wallet_core::Felt::from(deposit.amount) == amount,
                _ => false,
            };
            if !matches {
                return Err(invalid());
            }
            Ok(Arc::new(Strk20AccountProposal {
                wallet: Arc::downgrade(&self),
                generation: self.lock_epoch.load(Ordering::SeqCst),
                record,
                route,
                proved,
                deposit: effects.deposit,
                snapshot: ConfigSnapshot::new(class(), authority.0, &authority.1),
                config: auth.config(),
                stage: Mutex::new(Stage::Start),
            }))
        })
    }
}

#[uniffi::export]
impl Strk20AccountProposal {
    /// Drives the fee read and proposal. The collecting intent is returned by id.
    pub fn advance(&self, reply: StepReply) -> Result<MultisigTxStep, SendError> {
        let mut stage = self
            .stage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let wallet = self
            .wallet
            .upgrade()
            .filter(|wallet| wallet.session_generation() == Some(self.generation))
            .ok_or(SendError::Locked)?;
        let current = std::mem::replace(&mut *stage, Stage::Closed);
        match (current, reply) {
            (Stage::Start, StepReply::Start) => {
                *stage = Stage::Fee;
                Ok(MultisigTxStep::Rpc {
                    id: FEE_ID,
                    purpose: RpcPurpose::EstimateFee,
                    is_write: false,
                    body: pool_fee_request(FEE_ID, &self.route.pool_address),
                })
            }
            (
                Stage::Fee,
                StepReply::Rpc {
                    id: FEE_ID, body, ..
                },
            ) => {
                let FeeAnswer::Fee(amount) = judge_pool_fee(
                    &body,
                    FEE_ID,
                    crate::privacy::config::routing().limits.max_pool_fee,
                ) else {
                    return Ok(MultisigTxStep::Failed {
                        failure: crate::MultisigTxFailure::PreparationUnavailable,
                    });
                };
                let plan = self.proposal(&wallet, amount)?;
                let next = plan.advance(StepReply::Start)?;
                *stage = Stage::Proposal { plan };
                Ok(next)
            }
            (Stage::Proposal { plan }, reply) => {
                let next = plan.advance(reply)?;
                if matches!(next, MultisigTxStep::Rpc { .. }) {
                    *stage = Stage::Proposal { plan };
                }
                Ok(next)
            }
            _ => Err(SendError::OutOfOrder),
        }
    }

    pub fn cancel(&self) {
        *self
            .stage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Stage::Closed;
    }
}

impl Strk20AccountProposal {
    fn proposal(
        &self,
        wallet: &Arc<WalletCore>,
        fee: u128,
    ) -> Result<Arc<MultisigProposal>, SendError> {
        let mut calls = Vec::new();
        let strk = wallet_core::portfolio::registry::strk_address(networks::all())
            .and_then(felt::parse_non_zero)
            .ok_or(SendError::PlanClosed)?;
        let strk_deposit = self
            .deposit
            .filter(|deposit| deposit.token == strk)
            .map_or(0, |deposit| deposit.amount);
        let strk_total = fee.checked_add(strk_deposit).ok_or(SendError::PlanClosed)?;
        if strk_total > 0 {
            calls.push(erc20_approve(
                strk,
                self.route.pool,
                U256::from_u128(strk_total),
            ));
        }
        if let Some(deposit) = self.deposit.filter(|deposit| deposit.token != strk) {
            calls.push(erc20_approve(
                deposit.token,
                self.route.pool,
                U256::from_u128(deposit.amount),
            ));
        }
        calls.push(self.proved.call.clone());
        let calls = calls
            .into_iter()
            .map(|call: Call| MultisigCall {
                contract_address: felt::canonical(&call.contract_address),
                entrypoint: call.entrypoint,
                calldata: call.calldata.iter().map(felt::canonical).collect(),
            })
            .collect::<Vec<_>>();
        let plan = ProposePlan::new(
            &self.record,
            &calls,
            &self.config,
            class(),
            crate::MULTISIG_FEE_OVERHEAD,
        )
        .and_then(|plan| plan.with_proof(self.proved.proof.clone()))
        .map_err(|_| SendError::PlanClosed)?;
        Ok(MultisigProposal::new(
            wallet,
            self.generation,
            plan,
            self.record.clone(),
            self.snapshot.clone(),
            MultisigCallReview {
                summary: if self.deposit.is_some() {
                    "Shield into the multisig"
                } else {
                    "Register the multisig viewing key"
                }
                .into(),
                change: None,
                next_config: None,
            },
            false,
        ))
    }
}
