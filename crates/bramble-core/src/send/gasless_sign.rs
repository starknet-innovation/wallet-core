//! Signing a gasless transfer's checked outside execution (`gasless.rs`): with the account's key
//! (`WalletCore::plan_sign_scoped`), or, for a Ledger account, on its device inside its plan
//! (`Plan::sign_relay`, over `plan_device`'s exchange: app version, the stored key, the
//! signature verified on it, a lock stopping the APDUs). Either way the signature is over the hash
//! of the build the core checked against the reviewed call, and the transfer's row is journaled
//! before its execute is handed out (`recordRequiredRelaySignature`), so a lost answer cannot pay
//! twice; the relay's answer settles it, and files a batch's allowance changes, and a submission
//! that ends with the relay certainly never asked removes it (`forget_unsent`). The plan the send
//! was taken from keeps where it stands (`GaslessRun`), which is how a site's page is answered
//! (`DappSession::settle_invoke`).

use std::sync::PoisonError;

use wallet_core::activity::detail::gasless_fee_summary;
use wallet_core::activity::relay_signatures::RelayUserFee;
use wallet_core::gasless::{
    CheckedQuote, GaslessCode, GaslessError, GaslessFeeOffer, GaslessSubmission,
};
use wallet_core::gasless::{SubmitRound, SubmitStep};
use wallet_core::history::activity::RelayExecution;
use wallet_core::portfolio::wire::HttpOutcome;
use wallet_core::send::plan::{PendingRecord, PendingRow, PlanHost};
use wallet_core::send::plan_gasless::RelayStep;
use wallet_core::send::types::{Authorization, SendError as CoreSendError, SendFailureCode};
use wallet_core::send::u256::U256;
use wallet_core::Felt;

use super::gasless::{GaslessFee, GaslessFeeError, GaslessSubmitStep, Stage};
use super::plan::TransferPlan;
use super::types::{SendCancelOutcome, SendStep, StepReply};
use crate::activity::relay_signatures::RelayRecord;
use crate::activity::with_log;
use crate::felt;
use crate::wallet::WalletCore;

/// `INVOKE_NOT_JOURNALED`: the execution could not be filed before posting, so it was not posted.
const INVOKE_NOT_JOURNALED: &str =
    "The transaction could not be recorded before sending. Nothing was submitted — try again.";

/// The extension's `ledgerStarkHashSigner` refusal for a device signature that did not verify.
const LEDGER_VERIFY_FAILED: &str = "Ledger signature verification failed";

/// Where a gasless send taken from a plan stands. Only `Running` moves, and only once: to the
/// relay's hash, or to `Ended` (refused, lost, cancelled or locked; never paid in STRK instead).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GaslessRun {
    Idle,
    Running,
    Submitted(Felt),
    Ended,
}

/// How a plan has ended, read under one hold of its lock: what a site's page is answered from.
pub(crate) struct PlanEnd {
    pub(crate) run: GaslessRun,
    pub(crate) accepted: Option<Felt>,
    pub(crate) closed: bool,
    pub(crate) multisig_changed: bool,
    /// The node refused it (`SendFailureCode::NodeError`).
    pub(crate) node_refused: bool,
    pub(crate) signatures: u32,
}

impl TransferPlan {
    /// The plan's end and its gasless run together, so a take for gasless (which closes the
    /// plan and starts the run under the same lock) is never read half done.
    pub(crate) fn end_state(&self) -> PlanEnd {
        let plan = self.lock_plan();
        PlanEnd {
            run: self.gasless_run(),
            accepted: plan.accepted_invoke(),
            closed: plan.is_closed(),
            multisig_changed: plan.multisig_changed(),
            node_refused: plan.failure() == Some(SendFailureCode::NodeError),
            signatures: plan.signatures_made(),
        }
    }

    /// Where a gasless send taken from this plan stands. Locks the run alone; a caller holding
    /// the plan's lock may call it (order: plan, then run), never the reverse.
    pub(crate) fn gasless_run(&self) -> GaslessRun {
        *self
            .gasless_run
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn set_gasless_run(&self, next: GaslessRun) {
        let mut run = self
            .gasless_run
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if matches!(
            (*run, next),
            (GaslessRun::Idle, GaslessRun::Running)
                | (
                    GaslessRun::Running,
                    GaslessRun::Submitted(_) | GaslessRun::Ended
                )
        ) {
            *run = next;
        }
    }
}

impl GaslessFee {
    pub(super) fn check_pending(
        &self,
        core: &WalletCore,
        now_ms: u64,
    ) -> Result<(), GaslessFeeError> {
        if self.plan.relay_pending(core, now_ms) {
            return Err(GaslessFeeError::Refused {
                reason: "A gasless transaction is still pending for this account.".into(),
                retryable: false,
            });
        }
        Ok(())
    }

    /// Another plan could have journaled while the paymaster built this execution.
    pub(super) fn sign_step(
        &self,
        round: &mut SubmitRound<'static>,
        chosen: &GaslessFeeOffer,
        hash: &Felt,
        now_ms: u64,
    ) -> Result<Result<SubmitStep, GaslessSubmitStep>, GaslessFeeError> {
        let device = self.plan.signs_on_device();
        // The device plan judges cancellation itself. A site's grant must still be checked first.
        let core = if device && self.basis.origin.is_none() {
            self.plan.core.upgrade().ok_or(GaslessFeeError::Locked)?
        } else {
            self.core()?
        };
        self.check_pending(&core, now_ms)?;
        let signature = if device {
            let quote = round.checked().ok_or(GaslessFeeError::NotFound)?;
            match self.relay(self.plan.sign_relay(quote))? {
                Ok(signature) => signature,
                Err(device) => return Ok(Err(device)),
            }
        } else {
            self.sign(&core, hash)?
        };
        self.after_signed(round, chosen, &signature, now_ms).map(Ok)
    }

    /// Signs the checked hash for the plan's record, still in its session, and serialises the
    /// account's signature (`serializeAccountSignature`).
    fn sign(&self, core: &WalletCore, hash: &Felt) -> Result<Vec<Felt>, GaslessFeeError> {
        // Under the same session hold as the signature: a site's grant still names the account.
        let signature = core
            .plan_sign_scoped(
                self.plan.generation,
                &self.plan.signer_id,
                &self.plan.account_id,
                hash,
                true,
                self.basis.origin.as_deref(),
            )
            // A refusal names its cause: a site's grant gone, or the lock.
            .map_err(|_| self.core().err().unwrap_or(GaslessFeeError::Locked))?;
        let (r, s) = (felt::parse(&signature.r), felt::parse(&signature.s));
        let (Some(r), Some(s)) = (r, s) else {
            return Err(GaslessFeeError::Locked);
        };
        Ok(self.account.signature(r, s))
    }

    /// `recordRequiredRelaySignature`: files the signed message in the relay log ("Bramble" its
    /// origin, the signed fee on it), then the transfer's activity row, before its execute is
    /// posted: under the signed message's hash with the execution's nonce and deadline, so a lost
    /// answer still leaves a pending row that guards a second signature
    /// (`ActivityLog::relay_pending`). Whether both are stored, the row by this call: one already
    /// there may guard another submission of the message. When not, nothing may be posted.
    fn journal(
        &self,
        core: &WalletCore,
        quote: &CheckedQuote<'_>,
        offer: &GaslessFeeOffer,
        now_ms: u64,
    ) -> bool {
        let relay_row = RelayRecord {
            account_id: &self.plan.account_id,
            network: self.plan.network,
            checkable: matches!(
                self.account.authorization,
                Authorization::StarkPair | Authorization::ArgentSignerArray { .. }
            ),
            message_hash: quote.message_hash(),
            origin: self.basis.origin.as_deref().unwrap_or("Bramble"),
            typed_data: quote.typed_data(),
            user_fee: Some(RelayUserFee {
                amount: quote.user_fee().amount.clone(),
                decimals: offer.decimals,
                token: offer.label.clone(),
            }),
        };
        let basis = &self.basis;
        let Some(nonce) = quote.nonce() else {
            return false;
        };
        let relay = RelayExecution {
            nonce: felt::canonical(&nonce),
            execute_before: quote.execute_before(),
        };
        let user_fee = quote.user_fee();
        let amount = U256::from_decimal(&user_fee.amount).unwrap_or(U256::ZERO);
        let record = PendingRecord {
            hash: quote.message_hash(),
            kind: basis.row.clone(),
            summary: gasless_fee_summary(&basis.summary, &amount, offer.decimals, &user_fee.token),
            submitted_at: now_ms,
        };
        let message_hash = quote.message_hash();
        let stored = self
            .plan
            .record_row(core, record, Some(user_fee), Some((&relay, relay_row)))
            == PendingRow::Created;
        if stored {
            *self
                .journaled
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(message_hash);
        }
        stored
    }

    /// The account's `signature` over the checked execution: the execute, once its row is
    /// journaled (`recordRequiredRelaySignature`); nothing is posted without it.
    fn after_signed(
        &self,
        round: &mut SubmitRound<'static>,
        chosen: &GaslessFeeOffer,
        signature: &[Felt],
        now_ms: u64,
    ) -> Result<SubmitStep, GaslessFeeError> {
        let next = round.signed(signature, now_ms / 1000)?;
        let core = self.core()?;
        let quote = round.checked().ok_or(GaslessFeeError::NotFound)?;
        if !self.journal(&core, quote, chosen, now_ms) {
            return Err(GaslessFeeError::Refused {
                reason: INVOKE_NOT_JOURNALED.into(),
                retryable: false,
            });
        }
        Ok(next)
    }

    /// Judges the round's last answer. The round settles an execute as `Refused` only when every
    /// answer to it was the gateway's own refusal from before the relay was asked (any other ends
    /// it `Lost` at once), so that refusal alone removes the row. A round already over says
    /// nothing about its execute.
    pub(super) fn judge(
        &self,
        round: &mut SubmitRound<'static>,
        outcome: &HttpOutcome,
    ) -> Result<SubmitStep, GaslessError> {
        let live = round.checked().is_some();
        let step = round.accept(outcome);
        if live && matches!(step, Err(GaslessError::Refused { .. })) {
            self.forget_unsent();
        }
        step
    }

    /// Removes the row this submission journaled, if any, once it is certain that no execute was
    /// accepted: a row left pending would refuse every gasless fee until its deadline. Works
    /// after a lock. The relay log keeps the signature, whose nonce can still be read on chain.
    pub(super) fn forget_unsent(&self) {
        let journaled = self
            .journaled
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let (Some(message_hash), Some(core)) = (journaled, self.plan.core.upgrade()) else {
            return;
        };
        with_log(&core.data_dir, |log| {
            log.forget(&self.plan.account_id, &message_hash)
        });
    }

    /// The relay accepted: the journal row takes the transaction hash, one row, never two, and a
    /// batch's allowance changes are filed against it (`recordApproveAllowances`).
    pub(super) fn settle(&self, core: &WalletCore, submission: &GaslessSubmission) {
        self.plan
            .record_allowances(&submission.transaction_hash, &self.basis.allowances);
        let journaled = self
            .journaled
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(message_hash) = journaled else {
            return;
        };
        let account_id = &self.plan.account_id;
        with_log(&core.data_dir, |log| {
            log.settle_relay(account_id, &message_hash, &submission.transaction_hash)
        });
    }

    /// The device's part of a relay signature: the account's signature, or the step to hand the
    /// host (`Device`, `DeviceRetry`). A plan's failure ends the submission.
    pub(super) fn relay(
        &self,
        step: Result<RelayStep, CoreSendError>,
    ) -> Result<Result<Vec<Felt>, GaslessSubmitStep>, GaslessFeeError> {
        match step.map_err(|_| GaslessFeeError::NotFound)? {
            RelayStep::Signed(signature) => Ok(Ok(signature)),
            RelayStep::Step(SendStep::Device {
                apdu,
                signing_hash,
                account_address,
                ledger_index,
            }) => Ok(Err(GaslessSubmitStep::Device {
                apdu,
                signing_hash,
                account_address,
                ledger_index,
            })),
            RelayStep::Step(SendStep::DeviceRetry { reason }) => {
                Ok(Err(GaslessSubmitStep::DeviceRetry { reason }))
            }
            RelayStep::Step(SendStep::Failed { failure }) => Err(match failure.code {
                SendFailureCode::Locked => GaslessFeeError::Locked,
                SendFailureCode::DeviceRefused => GaslessFeeError::Refused {
                    reason: LEDGER_VERIFY_FAILED.into(),
                    retryable: false,
                },
                _ => GaslessError::from(GaslessCode::Unavailable).into(),
            }),
            RelayStep::Step(_) => Err(GaslessFeeError::NotFound),
        }
    }
}

#[uniffi::export]
impl GaslessFee {
    /// Cancels a Ledger submission before its signature is accepted. Once accepted, the
    /// submission stays available to settle the relay's answer.
    pub fn cancel(&self) -> SendCancelOutcome {
        let mut stage = self.stage();
        if !matches!(*stage, Stage::Submitting(..)) {
            return SendCancelOutcome::Inactive;
        }
        let mut plan = self.plan.lock_plan();
        if !plan.relaying() {
            return SendCancelOutcome::Inactive;
        }
        *stage = Stage::Spent;
        let outcome = plan.cancel();
        drop(plan);
        self.plan.set_gasless_run(GaslessRun::Ended);
        outcome
    }

    /// A Ledger account's device answer to the last `Device` step (`StepReply::Device` or
    /// `DeviceFailure`), or `RetryDevice` after `DeviceRetry`, at `now_ms` (the host's wall
    /// clock). Once the device's signature verified on the account's key, the execute to post.
    /// Any other reply, a lock, or a signature that does not verify ends the submission.
    pub fn advance_device(
        &self,
        reply: StepReply,
        now_ms: u64,
    ) -> Result<GaslessSubmitStep, GaslessFeeError> {
        let step = self.advance_device_step(reply, now_ms);
        self.end_if_spent();
        step
    }
}

impl GaslessFee {
    fn advance_device_step(
        &self,
        reply: StepReply,
        now_ms: u64,
    ) -> Result<GaslessSubmitStep, GaslessFeeError> {
        let step = {
            let mut stage = self.stage();
            let Stage::Submitting(round, chosen) = &mut *stage else {
                return Err(GaslessFeeError::NotFound);
            };
            // Check under the submission lock so a duplicate final reply cannot close a
            // submission whose signature another caller just completed.
            if !self.plan.relay_device_pending() {
                return Err(GaslessFeeError::NotFound);
            }
            let next =
                self.relay(self.plan.advance_relay(reply))
                    .and_then(|relayed| match relayed {
                        Ok(signature) => {
                            self.after_signed(round, chosen, &signature, now_ms).map(Ok)
                        }
                        Err(device) => Ok(Err(device)),
                    });
            match next {
                Ok(Ok(next)) => next,
                Ok(Err(device)) => return Ok(device),
                Err(error) => {
                    *stage = Stage::Spent;
                    return Err(error);
                }
            }
        };
        self.submit_step(step, now_ms)
    }
}
