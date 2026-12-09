//! The submit half of a plan, in the extension's order (`submitInvokeTransaction`,
//! `ensureAccountDeployed`, `submitAccountDeployment`): prove the chain again, re-read deployment
//! state and nonce, re-estimate against the reviewed ceilings, deploy when still needed, sign,
//! broadcast once, then confirm. Every write is preceded by a persisted pending activity record
//! keyed by its signed hash.

use crate::Felt;

use super::calls::ReviewFlag;
use super::fees::{self, Bounds, FeeQuote, FeeRefusal};
use super::judge::TxStatus;
use super::judge::{self, Answer, ChainAnswer, EstimateAnswer, Observation, WriteAnswer};
use super::plan::{
    DeploymentFor, Expect, Kind, PendingKind, PendingRecord, Plan, PlanHost, SignRefusal,
};
use super::plan_deploy::refusal_code;
use super::plan_device::{InvokeWrite, SignFor};
use super::plan_probe::{Outcome, Probe};
use super::plan_review::{with_reason, DEPLOY_SUMMARY};
use super::rpc_bodies::{self, InvokeTx};
use super::sign;
use super::types::{RpcPurpose, SendError, SendFailureCode as Code, SendStep};
use crate::felt;
use crate::kms::StarkSignature;

/// What a re-estimate at submit produced.
pub(super) enum Settled {
    Bounds(Bounds),
    /// Above the reviewed fee, or in another unit: nothing is signed; review it again.
    Raised(FeeQuote),
    Refused(Code),
}

/// `settledResourceBounds` / `checkedDeploymentBounds`, without the extension's headroom (audit
/// L7): the entry's bounds only when the spend they authorise is at most `reviewed`, in its unit.
pub(super) fn settle(
    plan: &Plan,
    entry: Option<&serde_json::Value>,
    reviewed: &FeeQuote,
    exceeded: Code,
    missing: Code,
) -> Settled {
    let Some(entry) = entry else {
        return Settled::Refused(missing);
    };
    match fees::quote(entry, plan.policy.fee_margin_percent) {
        Ok((_, quoted)) if fees::exceeds_reviewed(reviewed, &quoted, fees::NO_HEADROOM) => {
            Settled::Raised(quoted)
        }
        Ok((bounds, _)) => match fees::krusty_bounds(&bounds) {
            Ok(_) => Settled::Bounds(bounds),
            Err(refusal) => Settled::Refused(refusal_code(refusal)),
        },
        Err(FeeRefusal::BoundsOutOfRange) => Settled::Refused(exceeded),
        Err(refusal) => Settled::Refused(refusal_code(refusal)),
    }
}

impl Plan {
    /// Whether the plan submits an INVOKE (deploying first when it must).
    pub(super) fn is_invoke(&self) -> bool {
        self.invoke_calldata().is_some()
    }

    /// The `__execute__` calldata of the INVOKE this plan submits.
    pub(crate) fn invoke_calldata(&self) -> Option<&[Felt]> {
        match &self.kind {
            Kind::Transfer(transfer) => Some(&transfer.calldata),
            Kind::Invoke(invoke) => Some(&invoke.calldata),
            Kind::Deployment | Kind::Refresh { .. } | Kind::Authorize => None,
        }
    }

    /// The refusal for a class this wallet does not deploy, in the family's own words.
    fn not_deployable(&self) -> Code {
        if self.account.is_braavos() {
            Code::BraavosNotDeployable
        } else {
            Code::AccountNotDeployable
        }
    }

    /// `Confirm`: refuse a poisoned recipient and a moved session before anything else.
    pub(crate) fn confirm(&mut self, host: &dyn PlanHost) -> Result<SendStep, SendError> {
        if let Kind::Transfer(transfer) = &self.kind {
            if transfer.flags.contains(&ReviewFlag::AddressPoisoning) {
                return Ok(self.fail(Code::PoisonedRecipient, None));
            }
        }
        if !host.session_current() {
            return Ok(self.fail(Code::Locked, None));
        }
        if !self.can_confirm() {
            return Err(SendError::OutOfOrder);
        }
        self.work.reviewed_fee = self.work.fee;
        self.work.reviewed_deploy_fee = self.work.deploy_fee;
        // `submitPrepared`: a proof-bearing batch waits for its proving block first.
        if let Some(step) = self.start_proving(host) {
            return Ok(step);
        }
        Ok(self.prove_chain())
    }

    /// The submit's first read: the chain again.
    pub(super) fn prove_chain(&mut self) -> SendStep {
        self.rpc(Expect::SubmitChain, RpcPurpose::ChainId, false, |_, id| {
            crate::rpc::chain_id_request(id)
        })
    }

    /// A failure after an accepted automatic deployment names the deployment
    /// ("Account deployment … completed, but the following transaction could not be confirmed").
    pub(super) fn after_deployment(
        &mut self,
        deployment: Option<Felt>,
        code: Code,
        hash: Option<Felt>,
    ) -> SendStep {
        if let Some(deploy) = deployment {
            return self.fail(Code::DeploymentThenInvokeUnconfirmed, Some(deploy));
        }
        self.fail(code, hash)
    }

    pub(super) fn read_nonce(&mut self, expect: Expect) -> SendStep {
        self.rpc(expect, RpcPurpose::Nonce, false, |s, id| {
            rpc_bodies::nonce(id, &s.account.address)
        })
    }

    pub(crate) fn on_submit_reply(
        &mut self,
        host: &dyn PlanHost,
        expect: Expect,
        answer: Option<Answer>,
    ) -> SendStep {
        match expect {
            Expect::SubmitChain => match judge::chain(answer, self.account.network) {
                ChainAnswer::Match => self.probe(Probe::Submit),
                ChainAnswer::Mismatch => self.fail(Code::WrongChain, None),
                ChainAnswer::Unreadable => self.fail(Code::PreparationUnavailable, None),
            },
            Expect::SubmitNonce => {
                match judge::nonce(answer, self.is_invoke() && self.work.submit_deployed) {
                    Some(nonce) => {
                        self.work.nonce = nonce;
                        if let Some(step) = self.sign_recovery_query(host, true) {
                            return step;
                        }
                        if self.is_invoke() {
                            let deployed = self.work.submit_deployed;
                            self.rpc(
                                Expect::SubmitEstimate,
                                RpcPurpose::EstimateFee,
                                false,
                                |s, id| s.invoke_estimate_body(id, deployed),
                            )
                        } else {
                            self.estimate_deployment(
                                host,
                                Expect::DeployEstimate(DeploymentFor::Standalone),
                            )
                        }
                    }
                    None => self.fail(Code::PreparationUnavailable, None),
                }
            }
            Expect::SubmitEstimate => self.on_invoke_estimate(answer),
            Expect::DeployNonce(bounds) => match judge::nonce(answer, false) {
                Some(nonce) => {
                    self.work.nonce = nonce;
                    self.estimate_deployment(
                        host,
                        Expect::DeployEstimate(DeploymentFor::Invoke(bounds)),
                    )
                }
                None => self.fail(Code::DeploymentStatusUnknown, None),
            },
            Expect::DeployEstimate(purpose) => self.on_deploy_estimate(host, purpose, answer),
            Expect::DeployWrite { hash, purpose } => self.on_deploy_write(hash, purpose, answer),
            Expect::DeployStatus(poll) => self.on_deploy_status(host, poll, answer),
            Expect::DeployReceipt(poll) => self.on_deploy_receipt(host, poll, answer),
            Expect::InvokeNonce { bounds, deployment } => match judge::nonce(answer, true) {
                Some(nonce) => self.sign_and_send_invoke(host, nonce, bounds, deployment),
                None => self.after_deployment(deployment, Code::PreparationUnavailable, None),
            },
            Expect::InvokeWrite { hash, deployment } => {
                self.on_invoke_write(host, hash, deployment, answer)
            }
            Expect::ConfirmStatus | Expect::RefreshStatus => {
                self.on_confirm_status(host, expect, answer)
            }
            Expect::FeeReceipt(status) => {
                let Some(hash) = self.target_hash() else {
                    return self.fail(Code::SubmissionIndeterminate, None);
                };
                if let Some(fee) = judge::receipt_fee(answer.as_ref()) {
                    host.record_fee(&hash, &fee);
                }
                self.finish(host, status, hash)
            }
            _ => self.fail(Code::NodeError, None),
        }
    }

    /// The confirmation's account-state read concluded (`submitInvokeTransaction` /
    /// `submitAccountDeployment`).
    pub(crate) fn submit_probed(&mut self, outcome: Outcome) -> SendStep {
        match outcome {
            Outcome::Deployed if !self.is_invoke() => self.fail(Code::AlreadyDeployed, None),
            // A proof never rides with a deployment (see `review_probed`).
            Outcome::Undeployed if self.invoke_proof().is_some() => {
                self.fail(Code::PreparationUnavailable, None)
            }
            // `refuseUndeployedBraavos`: a send never deploys a Braavos account.
            Outcome::Undeployed
                if self.is_invoke()
                    && self.account.is_braavos()
                    && self.account.deployment.is_some() =>
            {
                self.fail(Code::BraavosDeployFirst, None)
            }
            // `accountDeployment` refuses a class this wallet does not deploy before any estimate.
            Outcome::Undeployed if self.account.deployment.is_none() => {
                let code = self.not_deployable();
                self.fail(code, None)
            }
            Outcome::Deployed | Outcome::Undeployed => {
                self.work.submit_deployed = matches!(outcome, Outcome::Deployed);
                self.read_nonce(Expect::SubmitNonce)
            }
            Outcome::Refused(failure) => self.refuse(failure),
            Outcome::NodeError => self.fail(Code::NodeError, None),
            Outcome::Unreadable => self.fail(Code::PreparationUnavailable, None),
        }
    }

    /// `ensureAccountDeployed`'s account-state read concluded.
    pub(crate) fn deploy_probed(&mut self, outcome: Outcome, bounds: Bounds) -> SendStep {
        match outcome {
            Outcome::Deployed => self.read_nonce(Expect::InvokeNonce {
                bounds,
                deployment: None,
            }),
            Outcome::Undeployed if self.work.reviewed_deploy_fee.is_none() => {
                self.fail(Code::ReviewedDeploymentFeeRequired, None)
            }
            Outcome::Undeployed if self.account.deployment.is_none() => {
                let code = self.not_deployable();
                self.fail(code, None)
            }
            Outcome::Undeployed => self.read_nonce(Expect::DeployNonce(bounds)),
            Outcome::Refused(failure) => self.refuse(failure),
            Outcome::NodeError => self.fail(Code::NodeError, None),
            Outcome::Unreadable => self.fail(Code::PreparationUnavailable, None),
        }
    }

    fn on_invoke_estimate(&mut self, answer: Option<Answer>) -> SendStep {
        if self.recovery_fee_changed(&answer) {
            return self.refuse_recovery(super::recovery::RecoveryRefusal::FeeChanged);
        }
        let deployed = self.work.submit_deployed;
        let Some(reviewed) = self.recovery_ceiling().or(self.work.reviewed_fee) else {
            return self.fail(Code::ReviewedFeeRequired, None);
        };
        let reason = judge::node_reason(&answer);
        let entries = match judge::estimate(answer) {
            EstimateAnswer::Entries(entries) => entries,
            EstimateAnswer::NodeError => {
                return with_reason(self.fail(Code::NodeError, None), reason)
            }
            EstimateAnswer::Unreadable => return self.fail(Code::PreparationUnavailable, None),
        };
        let entry = entries.get(usize::from(!deployed));
        match settle(
            self,
            entry,
            &reviewed,
            Code::ReviewedFeeExceeded,
            Code::NodeError,
        ) {
            Settled::Refused(code) => self.fail(code, None),
            Settled::Raised(fee) => {
                self.work.fee = Some(fee);
                self.review_raised_fee()
            }
            Settled::Bounds(bounds) => {
                if deployed {
                    self.read_nonce(Expect::InvokeNonce {
                        bounds,
                        deployment: None,
                    })
                } else {
                    self.probe(Probe::Deploy(bounds))
                }
            }
        }
    }

    fn sign_and_send_invoke(
        &mut self,
        host: &dyn PlanHost,
        nonce: Felt,
        bounds: Bounds,
        deployment: Option<Felt>,
    ) -> SendStep {
        let Some(calldata) = self.invoke_calldata() else {
            return self.fail(Code::ReviewedFeeRequired, None);
        };
        let calldata = calldata.to_vec();
        let facts = self
            .invoke_proof()
            .map_or(&[][..], |proof| &proof.proof_facts);
        let hash = match sign::invoke_hash_with_proof(
            self.account.network,
            &self.account.address,
            &calldata,
            &nonce,
            &bounds,
            facts,
        ) {
            Ok(hash) => hash,
            Err(refusal) => return self.after_deployment(deployment, refusal_code(refusal), None),
        };
        let write = InvokeWrite {
            nonce,
            bounds,
            deployment,
            calldata,
        };
        self.sign_for(host, hash, SignFor::Invoke(write))
    }

    /// Sends the invoke `hash` names, once signed: the only way an invoke's write leaves.
    pub(super) fn send_invoke(
        &mut self,
        host: &dyn PlanHost,
        hash: Felt,
        write: InvokeWrite,
        signature: Vec<Felt>,
    ) -> SendStep {
        let InvokeWrite {
            nonce,
            bounds,
            deployment,
            calldata,
        } = write;
        // A proof-bearing write is journaled first: if that fails, nothing leaves.
        if let Err(refused) = self.journal(host, &hash, &nonce) {
            return refused;
        }
        self.work.invoke_hash = Some(hash);
        self.persist_pending(host, &hash, true);
        self.rpc(
            Expect::InvokeWrite { hash, deployment },
            RpcPurpose::AddInvoke,
            true,
            |s, id| {
                rpc_bodies::add_invoke(
                    id,
                    &InvokeTx {
                        sender: &s.account.address,
                        calldata: &calldata,
                        nonce: &nonce,
                        bounds: Some(&bounds),
                        signature: &signature,
                        proof: s.invoke_proof(),
                    },
                )
            },
        )
    }

    /// The invoke's hash once the node accepted its write (`Broadcast`), for a dapp's
    /// `transaction_hash`; `None` before, or for a write that was not accepted.
    pub fn accepted_invoke(&self) -> Option<Felt> {
        self.work.invoke_hash.filter(|_| self.work.invoke_accepted)
    }

    /// Whether the plan has ended without a transaction to follow (refused, failed, closed).
    pub fn is_closed(&self) -> bool {
        matches!(self.stage, super::plan::Stage::Closed)
    }

    fn on_invoke_write(
        &mut self,
        host: &dyn PlanHost,
        hash: Felt,
        deployment: Option<Felt>,
        answer: Option<Answer>,
    ) -> SendStep {
        // Once signed, the invoke may land whatever the node answers, even an error (the
        // extension, which records only after an accepted write, differs here on purpose): its
        // record stays and every failure carries its hash.
        let reason = judge::node_reason(&answer);
        let written = judge::write(answer, &hash);
        self.record_write(host, &hash, &written);
        let code = match written {
            WriteAnswer::Accepted => {
                self.work.invoke_accepted = true;
                return self.broadcast(hash);
            }
            WriteAnswer::Mismatch => Code::HashMismatch,
            WriteAnswer::Indeterminate => Code::SubmissionIndeterminate,
            WriteAnswer::NodeError => Code::NodeError,
        };
        with_reason(self.after_deployment(deployment, code, Some(hash)), reason)
    }

    fn on_confirm_status(
        &mut self,
        host: &dyn PlanHost,
        expect: Expect,
        answer: Option<Answer>,
    ) -> SendStep {
        let Some(hash) = self.target_hash() else {
            return self.fail(Code::SubmissionIndeterminate, None);
        };
        let observation = judge::status(answer);
        let recorded = host.observe(&hash, observation);
        let status = recorded.unwrap_or(match observation {
            Observation::Found { status, .. } => status,
            _ => TxStatus::Pending,
        });
        if expect == Expect::RefreshStatus || status != TxStatus::Pending {
            // `tx-reconcile.ts`: a record that settled with a receipt reads its fee once, in the
            // same pass as the status; a failed read records nothing and settles the same.
            if matches!(status, TxStatus::Accepted | TxStatus::Reverted) && host.wants_fee(&hash) {
                return self.rpc(
                    Expect::FeeReceipt(status),
                    RpcPurpose::TransactionReceipt,
                    false,
                    |_, id| rpc_bodies::transaction_receipt(id, &hash),
                );
            }
            return self.finish(host, status, hash);
        }
        let next = self.work.checkpoint + 1;
        self.checkpoint(host, next)
    }

    /// Has the host sign under the plan's session and returns the account's signature array
    /// (`serializeAccountSignature`). The public key must be the account's.
    pub(super) fn sign(&mut self, host: &dyn PlanHost, hash: &Felt) -> Result<Vec<Felt>, Code> {
        self.sign_renewing(host, hash, true)
    }

    /// `sign`, renewing the idle window only when `renew` (a review's signature does not).
    pub(super) fn sign_renewing(
        &mut self,
        host: &dyn PlanHost,
        hash: &Felt,
        renew: bool,
    ) -> Result<Vec<Felt>, Code> {
        // A Ledger account never signs with a key (`plan_device`).
        if self.device.is_some() {
            return Err(Code::AccountClassUnsupported);
        }
        let StarkSignature { public_key, r, s } =
            host.sign(hash, renew).map_err(|refusal| match refusal {
                SignRefusal::Locked => Code::Locked,
                SignRefusal::Failed => Code::SigningFailed,
            })?;
        match (felt::parse(&public_key), felt::parse(&r), felt::parse(&s)) {
            (Some(public_key), Some(r), Some(s)) if public_key == self.account.public_key => {
                self.signatures += 1;
                Ok(self.account.signature(r, s))
            }
            _ => Err(Code::SigningFailed),
        }
    }

    /// Hands the host the pending record for a write about to leave the core.
    pub(super) fn persist_pending(&self, host: &dyn PlanHost, hash: &Felt, invoke: bool) {
        let (kind, summary) = match (&self.kind, invoke) {
            (Kind::Transfer(t), true) => (
                PendingKind::Transfer {
                    amount: t.amount_text.clone(),
                    recipient: t.recipient,
                    symbol: t.symbol.clone(),
                    token_address: t.token_address,
                },
                t.summary.clone(),
            ),
            (Kind::Invoke(invoke), true) => {
                (invoke.pending_kind(), invoke.activity_summary().to_string())
            }
            _ => (PendingKind::Deployment, DEPLOY_SUMMARY.to_string()),
        };
        host.record_pending(PendingRecord {
            hash: *hash,
            kind,
            summary,
            submitted_at: self.work.now_ms,
        });
    }
}
