//! The reviewed send a gasless fee may pay for (`handleReviewTransfer`'s offers and
//! `submitChosenTransfer`'s gasless branch; a site's batch through `estimateInvokeApprovalFee`'s
//! offers and `applyGaslessInvoke`): what the offer round and the submission need from a plan,
//! and the one hand-over from its STRK path to the gasless one. Only a send the review found short
//! of STRK (an FRI fee) qualifies, as the extension offers gasless only then. A transfer's
//! recipient passed the review's poisoning check, as a Confirm would require; a site's batch was
//! built by `Invoke::reviewed`, which refuses a poisoned payee or spender, and its calls are the
//! outside execution's calls exactly (`gasless::typed_data` binds them in order).
//!
//! A Ledger account (`Plan::with_device`) signs the outside execution on its device, as the
//! extension's `accountHashSigner` routes it: the plan taken for gasless stays open only to sign
//! the hash of a `CheckedQuote` (the gateway's build, checked against the reviewed calls), through
//! the same device exchange its invoke would use (`plan_device`), and hands the account's
//! signature back (`sign_relay`, `advance_relay`). It never signs a hash the host names.

use super::calls::{execute_calldata, Call, ReviewFlag};
use super::fees::{self, FeeQuote, FeeUnit};
use super::invoke::Invoke;
use super::plan::{Kind, PendingKind, Plan, PlanHost, Stage};
use super::plan_device::SignFor;
use super::types::{FeeAffordability, SendError, SendStep, StepReply};
use super::u256::U256;
use crate::allowances::calls::AllowanceChange;
use crate::gasless::{strk_affordability, CheckedQuote};
use crate::{felt, Felt};

/// Where a device plan's relay signature stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayStep {
    /// `SendStep::Device`, `SendStep::DeviceRetry` or `SendStep::Failed`, answered as a plan's.
    Step(SendStep),
    /// The account's signature over the checked outside execution, verified on its key.
    Signed(Vec<Felt>),
}

/// One reviewed send, as the gasless path takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GaslessBasis {
    /// The calls the outside execution must carry, in order: a transfer's one
    /// `buildErc20TransferCall`, or a site's batch exactly as `Invoke::reviewed` checked it.
    pub calls: Vec<Call>,
    /// The review's STRK fee (`fees.totalFee`), which the token reference converts.
    pub strk_fee: U256,
    /// Whether the review found the account deployed.
    pub deployed: bool,
    /// The send's activity row: its kind and its text before the fee is named.
    pub row: PendingKind,
    pub summary: String,
    /// The allowance changes the batch carries, filed once the relay accepts it.
    pub allowances: Vec<AllowanceChange>,
    /// The site that asked for the batch, whose relay row it is; `None` for the wallet's own.
    pub origin: Option<String>,
}

impl Plan {
    /// The gasless basis while this plan is reviewed, not confirmed, and short of STRK for its
    /// FRI fee; `None` otherwise. `strk` is the network's STRK, whose spend by a site's batch
    /// counts toward its shortfall (`gaslessStrkAffordability`). A transfer's recipient must not
    /// be poisoned. A batch qualifies only when a site asked for it (`with_dapp_origin`), it
    /// carries no proof and is no recovery, and the account is deployed: the relay cannot deploy.
    pub fn gasless_basis(&self, strk: &Felt) -> Option<GaslessBasis> {
        let review = self.current_review()?;
        let work = &self.work;
        let fee = match (work.requires_deployment, &work.fee, &work.deploy_fee) {
            (false, Some(fee), _) => *fee,
            (true, Some(fee), Some(deploy)) => fees::sum(fee, deploy)?,
            _ => return None,
        };
        let deployed = work.deployed == Some(true) && !work.requires_deployment;
        let qualifies = matches!(self.stage, Stage::Reviewed)
            && fee.unit == FeeUnit::Fri
            && fee.spend != U256::ZERO;
        let basis = match &self.kind {
            Kind::Transfer(transfer) => {
                let call = Call {
                    contract_address: transfer.token_address,
                    entrypoint: "transfer".into(),
                    calldata: vec![
                        transfer.recipient,
                        Felt::from(transfer.amount.low),
                        Felt::from(transfer.amount.high),
                    ],
                };
                // `execute_calldata` names the entrypoint (always by name); the outside execution
                // takes a felt entrypoint as its own selector (`selector_of`). Equal for this one
                // "transfer"; `invoke_basis` checks a batch's.
                let short = execute_calldata(std::slice::from_ref(&call)) == transfer.calldata
                    && !transfer.flags.contains(&ReviewFlag::AddressPoisoning)
                    && review.affordability == FeeAffordability::Insufficient;
                short.then(|| GaslessBasis {
                    calls: vec![call],
                    strk_fee: fee.spend,
                    deployed,
                    row: PendingKind::Transfer {
                        amount: transfer.amount_text.clone(),
                        recipient: transfer.recipient,
                        symbol: transfer.symbol.clone(),
                        token_address: transfer.token_address,
                    },
                    summary: transfer.summary.clone(),
                    allowances: Vec::new(),
                    origin: None,
                })?
            }
            Kind::Invoke(invoke) if deployed => invoke_basis(invoke, &fee, strk)?,
            _ => return None,
        };
        qualifies.then_some(basis)
    }

    /// Hands the reviewed send over to the gasless path, once: its basis, with the plan closed so
    /// its STRK path can never also be confirmed (the extension's held review is consumed the
    /// same way, and a failed gasless send never falls back to STRK). `None`, and the plan
    /// untouched, when it does not qualify. A device plan stays open for its relay signature
    /// alone (`sign_relay`).
    pub fn take_for_gasless(&mut self, strk: &Felt) -> Option<GaslessBasis> {
        let basis = self.gasless_basis(strk)?;
        self.stage = match self.device {
            Some(_) => Stage::Relay,
            None => Stage::Closed,
        };
        Some(basis)
    }

    /// Whether this plan's account signs on a device: its relay only through `sign_relay`.
    pub fn signs_on_device(&self) -> bool {
        self.device.is_some()
    }

    /// Starts signing `quote`'s outside execution on the device, once, for a device plan taken
    /// for gasless. Anything else is `OutOfOrder` and closes the plan.
    pub fn sign_relay(
        &mut self,
        host: &dyn PlanHost,
        quote: &CheckedQuote<'_>,
    ) -> Result<RelayStep, SendError> {
        if !matches!(self.stage, Stage::Relay) {
            self.close();
            return Err(SendError::OutOfOrder);
        }
        let step = self.sign_for(host, quote.message_hash(), SignFor::Relay);
        self.relay_step(step)
    }

    /// Feeds the device's answer (`Device`, `DeviceFailure`) or `RetryDevice` to the relay
    /// signature in progress.
    pub fn advance_relay(
        &mut self,
        host: &dyn PlanHost,
        reply: StepReply,
    ) -> Result<RelayStep, SendError> {
        if !self.relaying() {
            self.close();
            return Err(SendError::OutOfOrder);
        }
        let step = self.run(host, reply)?;
        self.relay_step(step)
    }

    /// Whether the plan was taken for gasless on a device and has not yet handed back (or
    /// failed) its relay signature: `sign_relay` or `advance_relay` is what it takes next.
    pub fn relaying(&self) -> bool {
        matches!(self.stage, Stage::Relay | Stage::Relayed(_)) || self.relay_device_pending()
    }

    /// Whether a relay signature has started and is waiting for a device reply or retry.
    pub fn relay_device_pending(&self) -> bool {
        match &self.stage {
            Stage::Device(wait) | Stage::DeviceRefused(wait) => wait.relays(),
            _ => false,
        }
    }

    /// `plan_device`'s end of a relay signature: parked for `relay_step` to hand back.
    pub(super) fn relayed(&mut self, signature: Vec<Felt>) -> SendStep {
        self.stage = Stage::Relayed(signature);
        // Never seen by a host: `relay_step` reads the stage instead.
        SendStep::Review
    }

    fn relay_step(&mut self, step: SendStep) -> Result<RelayStep, SendError> {
        match (std::mem::replace(&mut self.stage, Stage::Closed), step) {
            (Stage::Relayed(signature), _) => Ok(RelayStep::Signed(signature)),
            (stage, step @ (SendStep::Device { .. } | SendStep::DeviceRetry { .. })) => {
                self.stage = stage;
                Ok(RelayStep::Step(step))
            }
            (_, step @ SendStep::Failed { .. }) => Ok(RelayStep::Step(step)),
            _ => Err(SendError::OutOfOrder),
        }
    }
}

/// A site's reviewed batch as the gasless path takes it: its calls exactly as signed, when STRK
/// cannot cover the fee plus the STRK the calls spend.
fn invoke_basis(invoke: &Invoke, fee: &FeeQuote, strk: &Felt) -> Option<GaslessBasis> {
    let origin = invoke.dapp_origin.clone()?;
    let short = invoke.proof.is_none()
        && invoke.recovery.is_none()
        && execute_calldata(&invoke.calls) == invoke.calldata
        // `Invoke::reviewed`'s grammar admits no felt spelling, so the outside execution's
        // selector (`selector_of`) is the one `execute_calldata` signs.
        && invoke.calls.iter().all(|call| felt::parse(&call.entrypoint).is_none())
        && strk_affordability(
            &invoke.calls,
            strk,
            invoke.fee_balance,
            Some((fee.spend, fee.unit)),
        ) == FeeAffordability::Insufficient;
    short.then(|| GaslessBasis {
        calls: invoke.calls.clone(),
        strk_fee: fee.spend,
        deployed: true,
        row: invoke.pending_kind(),
        summary: invoke.activity_summary().to_string(),
        allowances: invoke.allowances.clone(),
        origin: Some(origin),
    })
}
