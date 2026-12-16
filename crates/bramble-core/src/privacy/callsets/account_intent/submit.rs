//! SNIP-36 submission checks and the durable journal boundary.

use wallet_core::privacy::{proof_validity_request, within_proof_window};
use wallet_core::send::fees::{quote, Bounds, FeeUnit};
use wallet_core::send::judge::{self, EstimateAnswer};
use wallet_core::send::maturity::{
    Claim, LiveClaim, MaturityRecord, MaturityScope, SignedSubmission,
};
use wallet_core::send::maturity_store::MaturityStore;
use wallet_core::send::multisig_invoke_plan::SubmitPlan;
use wallet_core::send::rpc_bodies;

use super::{
    invalid, matching_proof, maturity, proof_base_block, review, route_for, CoreError, Record,
    SigningIntent, WalletCore,
};
use crate::catalogs::networks::WALLET_GATEWAY_HOSTS;
use crate::multisig_tx::{MultisigTxFailure as Failure, MultisigTxStep as Step};
use crate::send::types::{RpcPurpose, SendError, StepReply};
use crate::{
    felt,
    multisig_tx_ops::{class, summary_length},
};
use wallet_core::accounts::multisig::ArgentMultisigConfig;

const TIP: u64 = 1 << 41;
const VALIDITY: u64 = TIP + 1;
const FEE: u64 = TIP + 2;
const NONCE: u64 = TIP + 3;

enum Stage {
    Start,
    Tip,
    Validity(u64),
    Fee,
    Nonce,
    Ready,
}

pub(crate) struct PrivateSubmission {
    maturity: maturity::MaturityAccess,
    scope: MaturityScope,
    _claim: LiveClaim,
    previous: Option<MaturityRecord>,
    signed: SignedSubmission,
    block: u64,
    bounds: Bounds,
    stage: Stage,
}

pub(crate) fn plans(
    wallet: &WalletCore,
    record: &Record,
    intent: &SigningIntent,
    config: &ArgentMultisigConfig,
) -> Result<(SubmitPlan, Option<PrivateSubmission>), CoreError> {
    let Some(proof) = matching_proof(wallet, record, intent)? else {
        let plan = SubmitPlan::new(
            intent,
            config,
            class(),
            summary_length(),
            WALLET_GATEWAY_HOSTS,
        )
        .map_err(|_| invalid())?;
        return Ok((plan, None));
    };
    let reviewed = wallet
        .with_session(false, |session| {
            review(&session.payload, record, &intent.prepared)
        })?
        .ok_or_else(invalid)?;
    let plan = SubmitPlan::with_proof(
        intent,
        config,
        class(),
        summary_length(),
        WALLET_GATEWAY_HOSTS,
        proof,
    )
    .map_err(|_| invalid())?;
    let route = route_for(record)?;
    let sender = felt::parse_canonical_non_zero(&record.address).ok_or_else(invalid)?;
    let scope = MaturityScope::of(route.network, &sender, route.pool).ok_or_else(invalid)?;
    let _file = maturity::lock_file();
    let maturity = maturity::MaturityAccess::new(wallet);
    let host = maturity.host();
    let claim = host.live.claim(&scope).ok_or_else(|| {
        super::prior_in_flight("an earlier private transaction is still unresolved")
    })?;
    let previous = MaturityStore::new(host.storage)
        .read(&scope)
        .map_err(|_| super::refused("STRK20 maturity record unavailable"))?;
    let prior_valid = match &previous {
        None => true,
        Some(
            MaturityRecord::Released { accepted_block }
            | MaturityRecord::Submitted {
                accepted_block: Some(accepted_block),
                ..
            },
        ) => *accepted_block < reviewed.proving_block,
        _ => false,
    };
    if !prior_valid {
        return Err(super::prior_unresolved(
            "an earlier private transaction is unresolved or the proof expired",
        ));
    }
    Ok((
        plan,
        Some(PrivateSubmission {
            maturity,
            scope,
            _claim: claim,
            previous,
            signed: SignedSubmission {
                sender,
                nonce: felt::parse_canonical(&intent.prepared.nonce).ok_or_else(invalid)?,
                transaction_hash: felt::parse_canonical_non_zero(&intent.prepared.transaction_hash)
                    .ok_or_else(invalid)?,
            },
            block: reviewed.proving_block,
            bounds: intent
                .prepared
                .resource_bounds
                .to_bounds()
                .ok_or_else(invalid)?,
            stage: Stage::Start,
        }),
    ))
}

fn rpc(id: u64, body: String, purpose: RpcPurpose) -> Step {
    Step::Rpc {
        id,
        body,
        purpose,
        is_write: false,
    }
}

impl PrivateSubmission {
    pub(crate) fn preflight(
        &mut self,
        reply: &StepReply,
        plan: &SubmitPlan,
    ) -> Result<Option<Step>, SendError> {
        let failure = |failure| Ok(Some(Step::Failed { failure }));
        let next = match self.stage {
            Stage::Start if matches!(reply, StepReply::Start) => {
                self.stage = Stage::Tip;
                rpc(
                    TIP,
                    rpc_bodies::block_number(TIP),
                    RpcPurpose::AcceptedBlock,
                )
            }
            Stage::Tip => {
                let Some(current) =
                    judge::block_number(answer(reply, TIP)?).and_then(|tip| tip.checked_add(1))
                else {
                    return failure(Failure::PreparationUnavailable);
                };
                self.stage = Stage::Validity(current);
                rpc(
                    VALIDITY,
                    proof_validity_request(VALIDITY, &self.scope.pool),
                    RpcPurpose::AcceptedBlock,
                )
            }
            Stage::Validity(current) => {
                let Ok(values) = judge::call_felts(answer(reply, VALIDITY)?) else {
                    return failure(Failure::PreparationUnavailable);
                };
                let [validity] = values.as_slice() else {
                    return failure(Failure::PreparationUnavailable);
                };
                if !within_proof_window(self.block, current, validity) {
                    return failure(Failure::PreparationUnavailable);
                }
                self.stage = Stage::Fee;
                rpc(
                    FEE,
                    plan.proof_fee_request(FEE).ok_or(SendError::PlanClosed)?,
                    RpcPurpose::EstimateFee,
                )
            }
            Stage::Fee => {
                let EstimateAnswer::Entries(entries) = judge::estimate(answer(reply, FEE)?) else {
                    return failure(Failure::PreparationUnavailable);
                };
                let [entry] = entries.as_slice() else {
                    return failure(Failure::PreparationUnavailable);
                };
                let Ok((needed, quoted)) = quote(entry, 0) else {
                    return failure(Failure::PreparationUnavailable);
                };
                let fits = [
                    self.bounds.l1_gas,
                    self.bounds.l2_gas,
                    self.bounds.l1_data_gas,
                ]
                .into_iter()
                .zip([needed.l1_gas, needed.l2_gas, needed.l1_data_gas])
                .all(|(limit, need)| {
                    limit.max_amount >= need.max_amount
                        && limit.max_price_per_unit >= need.max_price_per_unit
                });
                if !fits || quoted.unit != FeeUnit::Fri {
                    return failure(Failure::FeeExpired);
                }
                self.stage = Stage::Nonce;
                rpc(
                    NONCE,
                    rpc_bodies::nonce(NONCE, &self.signed.sender),
                    RpcPurpose::Nonce,
                )
            }
            Stage::Nonce => {
                if judge::deployed_nonce(answer(reply, NONCE)?) != Some(self.signed.nonce) {
                    return failure(Failure::PreparationUnavailable);
                }
                self.stage = Stage::Ready;
                return Ok(None);
            }
            Stage::Ready => return Ok(None),
            _ => return Err(SendError::OutOfOrder),
        };
        Ok(Some(next))
    }

    pub(crate) fn starting_plan(&self, reply: &StepReply) -> bool {
        matches!(self.stage, Stage::Ready) && matches!(reply, StepReply::Rpc { id: NONCE, .. })
    }

    pub(crate) fn journal(&self) -> bool {
        let host = self.maturity.host();
        let store = MaturityStore::new(host.storage);
        if store.read(&self.scope).ok() != Some(self.previous.clone()) {
            return false;
        }
        store
            .write(
                &self.scope,
                Some(&MaturityRecord::Submitting(Claim::Signed(self.signed))),
            )
            .is_ok()
    }

    pub(crate) fn settle(&self, accepted: bool) {
        let host = self.maturity.host();
        let store = MaturityStore::new(host.storage);
        let submitted = MaturityRecord::Submitted {
            transaction_hash: self.signed.transaction_hash,
            accepted_block: None,
        };
        let updated = if accepted {
            Some(&submitted)
        } else {
            self.previous.as_ref()
        };
        let _ = store.replace_if_current_hash(&self.scope, &self.signed.transaction_hash, updated);
    }
}

/// Records positive chain evidence of a co-owner's signed proof transaction. A conflicting
/// unresolved write keeps its place in the same maturity scope.
pub(crate) fn observe(
    wallet: &WalletCore,
    record: &Record,
    intent: &SigningIntent,
) -> Result<(), CoreError> {
    let _file = maturity::lock_file();
    observe_held(wallet, record, intent)
}

/// [`observe`] for a caller already holding the maturity file lock.
pub(crate) fn observe_held(
    wallet: &WalletCore,
    record: &Record,
    intent: &SigningIntent,
) -> Result<(), CoreError> {
    if intent.prepared.proof_facts.is_none() {
        return Ok(());
    }
    let proving_block = intent
        .prepared
        .checked_proof_facts()
        .and_then(|facts| proof_base_block(&facts))
        .ok_or_else(invalid)?;
    let route = route_for(record)?;
    let account = felt::parse_canonical_non_zero(&record.address).ok_or_else(invalid)?;
    let hash =
        felt::parse_canonical_non_zero(&intent.prepared.transaction_hash).ok_or_else(invalid)?;
    let scope = MaturityScope::of(route.network, &account, route.pool).ok_or_else(invalid)?;
    let maturity = maturity::MaturityAccess::new(wallet);
    let host = maturity.host();
    let store = MaturityStore::new(host.storage);
    let current = store
        .read(&scope)
        .map_err(|_| crate::files::storage("read STRK20 maturity journal"))?;
    match current {
        Some(MaturityRecord::Submitted {
            transaction_hash, ..
        }) if transaction_hash == hash => return Ok(()),
        Some(MaturityRecord::Submitting(Claim::Signed(signed)))
            if signed.transaction_hash == hash => {}
        Some(
            MaturityRecord::Released { accepted_block }
            | MaturityRecord::Submitted {
                accepted_block: Some(accepted_block),
                ..
            },
        ) if accepted_block < proving_block => {}
        None => {}
        _ => {
            return Err(crate::files::storage(
                "STRK20 maturity journal has an unresolved write",
            ))
        }
    }
    if host.live.is_live(&scope) {
        return Err(crate::files::storage("STRK20 maturity scope is active"));
    }
    store
        .write(
            &scope,
            Some(&MaturityRecord::Submitted {
                transaction_hash: hash,
                accepted_block: None,
            }),
        )
        .map_err(|_| crate::files::storage("write STRK20 maturity journal"))
}

fn answer(reply: &StepReply, expected: u64) -> Result<Option<judge::Answer>, SendError> {
    match reply {
        StepReply::Rpc { id, body, .. } if *id == expected => Ok(judge::answer(body, expected)),
        StepReply::TransportFailure { id, .. } if *id == expected => Ok(None),
        _ => Err(SendError::OutOfOrder),
    }
}
