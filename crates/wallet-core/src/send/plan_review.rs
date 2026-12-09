//! The review half of a plan: prove the chain, read deployment state and nonce, estimate the
//! invoke (bulk with the deployment when undeployed) and the deployment, then build the review.
//! Mirrors `reviewWalletFundedFees` + `estimateInvokeFee` + `estimateAccountDeploymentFee`.

use crate::Felt;
use serde_json::Value;

use super::calls::ReviewFlag;
use super::fees::FeeUnit;
use super::fees::{self, FeeQuote};
use super::judge::{self, Answer, ChainAnswer, EstimateAnswer};
use super::plan::PlanHost;
use super::plan::{Expect, Kind, Plan};
use super::plan_probe::{Outcome, Probe};
use super::rpc_bodies::{self, DeployTx, InvokeTx};
use super::types::{FeeAffordability, RpcPurpose, SendFailureCode, SendStep, TransferReview};
use crate::felt;
use crate::js::felt::{address_label, address_text};

/// The standalone Deploy account summary (`deployment-ops.ts`).
pub const DEPLOY_SUMMARY: &str = "Deploy account contract";

/// A `NodeError` failure keeps the node's reason, if it gave one, as its `detail`.
pub(super) fn with_reason(mut step: SendStep, reason: Option<String>) -> SendStep {
    if let SendStep::Failed { failure } = &mut step {
        if failure.code == SendFailureCode::NodeError {
            failure.detail = reason;
        }
    }
    step
}

/// A quote from the estimate entry at `index`, or `None` when absent or unusable.
fn entry_quote(entries: &[Value], index: usize, margin_percent: u32) -> Option<FeeQuote> {
    fees::quote(entries.get(index)?, margin_percent)
        .ok()
        .map(|(_, quote)| quote)
}

impl Plan {
    /// The INVOKE this plan estimates, at `nonce`, with the account's query signature.
    pub(crate) fn invoke_tx<'a>(
        &'a self,
        nonce: &'a Felt,
        signature: &'a [Felt],
    ) -> Option<InvokeTx<'a>> {
        Some(InvokeTx {
            sender: &self.account.address,
            calldata: self.invoke_calldata()?,
            nonce,
            bounds: None,
            signature,
            proof: self.invoke_proof(),
        })
    }

    /// The DEPLOY_ACCOUNT this plan estimates, at `nonce`; `None` when the account's class is
    /// not one this wallet deploys.
    pub(crate) fn deploy_tx<'a>(
        &'a self,
        nonce: &'a Felt,
        signature: &'a [Felt],
    ) -> Option<DeployTx<'a>> {
        let deployment = self.account.deployment.as_ref()?;
        Some(DeployTx {
            class_hash: &deployment.class_hash,
            salt: &deployment.salt,
            constructor_calldata: &deployment.constructor_calldata,
            nonce,
            bounds: None,
            signature,
        })
    }

    /// `[INVOKE]` when deployed, `[DEPLOY_ACCOUNT nonce, INVOKE nonce + 1]` when not.
    pub(crate) fn invoke_estimate_body(&self, id: u64, deployed: bool) -> String {
        let nonce = self.work.nonce;
        // A Braavos recovery's estimate carries its signed query hash (`sign_recovery_query`).
        let query =
            (self.work.query_signature.clone()).unwrap_or_else(|| self.account.query_signature());
        // Ready and a multisig validate their query signature (`argentQueryAccount`); a
        // recovery's estimate is always validated.
        let skip =
            self.recovery().is_none() && !self.account.is_argent() && !self.account.is_multisig();
        if deployed {
            return rpc_bodies::estimate(id, self.invoke_tx(&nonce, &query).as_ref(), None, skip);
        }
        let next = nonce + Felt::ONE;
        rpc_bodies::estimate(
            id,
            self.invoke_tx(&next, &query).as_ref(),
            self.deploy_tx(&nonce, &query).as_ref(),
            skip,
        )
    }

    fn read_deploy_nonce(&mut self) -> SendStep {
        self.rpc(
            Expect::ReviewDeployNonce,
            RpcPurpose::Nonce,
            false,
            |s, id| rpc_bodies::nonce(id, &s.account.address),
        )
    }

    /// The review's deployment estimate: Ready re-reads the account first, as
    /// `estimateAccountDeploymentFee` does; a class this wallet does not deploy has no estimate.
    fn review_deployment(&mut self) -> SendStep {
        if self.account.is_argent() {
            return self.probe(Probe::ReviewDeploy);
        }
        self.read_deploy_nonce()
    }

    /// The review's account-state read concluded.
    pub(crate) fn review_probed(&mut self, outcome: Outcome) -> SendStep {
        let address = self.account.address;
        match outcome {
            Outcome::Deployed => {
                self.work.deployed = Some(true);
                if matches!(self.kind, Kind::Deployment) {
                    self.work.already_deployed = true;
                    return self.review();
                }
                self.rpc(Expect::ReviewNonce, RpcPurpose::Nonce, false, |_, id| {
                    rpc_bodies::nonce(id, &address)
                })
            }
            Outcome::Undeployed => {
                self.work.deployed = Some(false);
                self.work.requires_deployment = true;
                if matches!(self.kind, Kind::Deployment) {
                    // The probe just made is the deployment estimate's own read.
                    return self.read_deploy_nonce_if_deployable();
                }
                // A proof exists only for a deployed account (the extension proves once the
                // account's class is visible): never bundle a deployment with one.
                if self.invoke_proof().is_some() {
                    return self.fail(SendFailureCode::PreparationUnavailable, None);
                }
                // `refuseUndeployedBraavos`: Braavos deploys only through its own reviewed
                // deployment, never inside a send; the base class cannot deploy at all.
                if self.account.is_braavos() {
                    return match self.account.deployment {
                        Some(_) => self.fail(SendFailureCode::BraavosDeployFirst, None),
                        None => self.fail(SendFailureCode::BraavosNotDeployable, None),
                    };
                }
                if self.account.deployment.is_none() {
                    // `accountDeployment` refuses before the bulk estimate reads a nonce.
                    return self.review_deployment();
                }
                self.rpc(Expect::ReviewNonce, RpcPurpose::Nonce, false, |_, id| {
                    rpc_bodies::nonce(id, &address)
                })
            }
            // Braavos names the reason (`requireCompatibleBraavosSigner`), and so does a multisig
            // or OpenZeppelin account running another class (the extension shows the multisig as
            // already deployed, and reads no OpenZeppelin class). Ready keeps a fee-failed
            // review: its wire fixture stops on that screen, not on a thrown code.
            Outcome::Refused(failure) if !self.account.is_argent() => self.refuse(failure),
            Outcome::Refused(_) => {
                self.work.deployed = Some(true);
                self.review()
            }
            Outcome::NodeError | Outcome::Unreadable => self.review_unknown(),
        }
    }

    /// Ready's re-read before the deployment estimate: any usable state proceeds to the estimate
    /// (the extension ignores the answer); a refusal or failed read fails the deployment fee.
    pub(crate) fn review_deploy_probed(&mut self, outcome: Outcome) -> SendStep {
        match outcome {
            Outcome::Deployed | Outcome::Undeployed => self.read_deploy_nonce_if_deployable(),
            Outcome::Refused(failure) if self.account.is_braavos() => self.refuse(failure),
            Outcome::Refused(_) | Outcome::NodeError | Outcome::Unreadable => self.review(),
        }
    }

    fn read_deploy_nonce_if_deployable(&mut self) -> SendStep {
        if self.account.deployment.is_none() {
            // A Braavos base class has nothing to quote: the extension throws before a nonce read.
            if self.account.is_braavos() {
                return self.fail(SendFailureCode::BraavosNotDeployable, None);
            }
            return self.review();
        }
        self.read_deploy_nonce()
    }

    pub(crate) fn on_review_reply(
        &mut self,
        host: &dyn PlanHost,
        expect: Expect,
        answer: Option<Answer>,
    ) -> SendStep {
        match expect {
            Expect::ReviewChain => match judge::chain(answer, self.account.network) {
                ChainAnswer::Match if matches!(self.kind, Kind::Authorize) => {
                    self.probe(Probe::Authorize)
                }
                ChainAnswer::Match => self.probe(Probe::Review),
                ChainAnswer::Unreadable if matches!(self.kind, Kind::Authorize) => {
                    self.fail(SendFailureCode::NodeError, None)
                }
                ChainAnswer::Mismatch => self.fail(SendFailureCode::WrongChain, None),
                ChainAnswer::Unreadable => self.review_unknown(),
            },
            Expect::ReviewNonce => {
                let deployed = self.work.deployed == Some(true);
                match judge::nonce(answer, deployed) {
                    Some(nonce) => {
                        self.work.nonce = nonce;
                        if let Some(step) = self.sign_recovery_query(host, false) {
                            return step;
                        }
                        self.rpc(
                            Expect::ReviewEstimate,
                            RpcPurpose::EstimateFee,
                            false,
                            |s, id| s.invoke_estimate_body(id, deployed),
                        )
                    }
                    None if deployed => self.review(),
                    None => self.review_deployment(),
                }
            }
            Expect::ReviewEstimate if self.recovery().is_some() => self.recovery_estimated(answer),
            Expect::ReviewEstimate => {
                let deployed = self.work.deployed == Some(true);
                self.work.fee_rejection = judge::node_reason(&answer);
                if let EstimateAnswer::Entries(entries) = judge::estimate(answer) {
                    let margin = self.policy.fee_margin_percent;
                    self.work.fee = entry_quote(&entries, usize::from(!deployed), margin);
                }
                if deployed {
                    self.review()
                } else {
                    self.review_deployment()
                }
            }
            Expect::ReviewDeployNonce => match judge::nonce(answer, false) {
                Some(nonce) => {
                    self.work.nonce = nonce;
                    self.estimate_deployment(host, Expect::ReviewDeployEstimate)
                }
                None => self.review(),
            },
            Expect::ReviewDeployEstimate => {
                if let EstimateAnswer::Entries(entries) = judge::estimate(answer) {
                    let margin = self.policy.fee_margin_percent;
                    self.work.deploy_fee = entry_quote(&entries, 0, margin);
                }
                self.review()
            }
            _ => self.fail(SendFailureCode::NodeError, None),
        }
    }

    /// The submit's re-estimate came back above the reviewed fee (audit L7; the extension signs
    /// up to `REVIEWED_FEE_HEADROOM`): nothing was signed, and the plan returns to review with
    /// the new fee, marked `fee_increased`, for the person to confirm the higher figure.
    pub(super) fn review_raised_fee(&mut self) -> SendStep {
        self.work.fee_increased = true;
        self.keep_claim_for_review();
        self.review()
    }

    /// Deployment state unknown: both fees fail closed, as `reviewWalletFundedFees` does.
    fn review_unknown(&mut self) -> SendStep {
        self.work.requires_deployment = true;
        self.work.fee = None;
        self.work.deploy_fee = None;
        self.review()
    }

    /// Whether the reviewed state lets `Confirm` proceed.
    pub(crate) fn can_confirm(&self) -> bool {
        let work = &self.work;
        match &self.kind {
            // A known shortfall refuses (audit L7; the extension only warns); `Unknown` does not.
            Kind::Transfer(transfer) => {
                !transfer.flags.contains(&ReviewFlag::AddressPoisoning)
                    && work.fee.is_some()
                    && (!work.requires_deployment || work.deploy_fee.is_some())
                    && self.affordability() != FeeAffordability::Insufficient
            }
            Kind::Invoke(_) => {
                work.fee.is_some()
                    && (!work.requires_deployment || work.deploy_fee.is_some())
                    && self.affordability() != FeeAffordability::Insufficient
            }
            Kind::Deployment => !work.already_deployed && work.deploy_fee.is_some(),
            Kind::Refresh { .. } | Kind::Authorize => false,
        }
    }

    // `resolveFeeAffordability`: FRI fees only; a transfer's amount counts when it sends STRK. A
    // batch's verdict is fee-only, as the dapp invoke card's (`estimateInvokeApprovalFee`): the
    // STRK its calls spend counts only toward the gasless offer, which is not ported.
    fn affordability(&self) -> FeeAffordability {
        let (balance, spent) = match &self.kind {
            Kind::Transfer(t) => (t.fee_balance, t.is_strk.then_some(t.amount)),
            Kind::Invoke(invoke) => (invoke.fee_balance, None),
            Kind::Deployment | Kind::Refresh { .. } | Kind::Authorize => {
                return FeeAffordability::Unknown
            }
        };
        let total = match (
            self.work.requires_deployment,
            &self.work.fee,
            &self.work.deploy_fee,
        ) {
            (false, Some(fee), _) => Some(*fee),
            (true, Some(fee), Some(deploy)) => fees::sum(fee, deploy),
            _ => None,
        };
        let (Some(total), Some(balance)) = (total, balance) else {
            return FeeAffordability::Unknown;
        };
        if total.unit != FeeUnit::Fri {
            return FeeAffordability::Unknown;
        }
        let required = match spent {
            Some(spent) => total.spend.checked_add(spent),
            None => Some(total.spend),
        };
        match required {
            Some(required) if balance >= required => FeeAffordability::Sufficient,
            _ => FeeAffordability::Insufficient,
        }
    }

    /// The review of an INVOKE (and its deployment, when the account needs one) with `summary`:
    /// a batch's whole review, and the fee half of a transfer's.
    fn invoke_review(&self, summary: String) -> TransferReview {
        let work = &self.work;
        let requires_deployment = work.requires_deployment && !work.already_deployed;
        TransferReview {
            summary,
            recipient: String::new(),
            recipient_short: String::new(),
            amount_display: String::new(),
            token_symbol: String::new(),
            fee: work.fee.as_ref().map(fees::fee_amount),
            fee_estimate_failed: work.fee.is_none(),
            fee_rejection: work.fee_rejection.clone(),
            deployment_fee: work.deploy_fee.as_ref().map(fees::fee_amount),
            deployment_fee_estimate_failed: requires_deployment && work.deploy_fee.is_none(),
            requires_deployment,
            already_deployed: false,
            affordability: self.affordability(),
            flags: Vec::new(),
            can_confirm: self.can_confirm(),
            fee_increased: work.fee_increased,
        }
    }

    pub(crate) fn review(&mut self) -> SendStep {
        let work = &self.work;
        let requires_deployment = work.requires_deployment && !work.already_deployed;
        let review = match &self.kind {
            Kind::Transfer(transfer) => {
                let recipient = felt::canonical(&transfer.recipient);
                TransferReview {
                    recipient_short: address_label(&recipient),
                    recipient: address_text(&recipient),
                    amount_display: transfer.amount_text.clone(),
                    token_symbol: transfer.symbol.clone(),
                    flags: transfer.flags.clone(),
                    ..self.invoke_review(transfer.summary.clone())
                }
            }
            Kind::Invoke(invoke) => self.invoke_review(invoke.summary.clone()),
            Kind::Deployment | Kind::Refresh { .. } | Kind::Authorize => {
                let address = felt::canonical(&self.account.address);
                TransferReview {
                    summary: DEPLOY_SUMMARY.into(),
                    recipient_short: address_label(&address),
                    recipient: address_text(&address),
                    amount_display: String::new(),
                    token_symbol: String::new(),
                    fee: None,
                    fee_estimate_failed: false,
                    fee_rejection: None,
                    deployment_fee: work.deploy_fee.as_ref().map(fees::fee_amount),
                    deployment_fee_estimate_failed: !work.already_deployed
                        && work.deploy_fee.is_none(),
                    requires_deployment,
                    already_deployed: work.already_deployed,
                    affordability: FeeAffordability::Unknown,
                    flags: Vec::new(),
                    can_confirm: self.can_confirm(),
                    fee_increased: work.fee_increased,
                }
            }
        };
        self.reviewed(review)
    }
}
