//! A recovery plan's reads (audit A14b), where the extension's `argent-recovery.ts` and
//! `braavos-recovery.ts` make them:
//!
//! - The plan's own account-state read at one accepted block (`plan_probe`), whose refusal of a
//!   guardian or a 2FA signer with nothing pending is, here, the one state the flow applies to.
//!   Any other answer refuses with the extension's sentence for it.
//! - Ready, at the same block: the backup guardian (which must be absent), the escape and its
//!   security period, the live step (which must be the plan's, and for a start any escape it
//!   would cancel must be the one the review showed), then the escape limit: the last attempt
//!   of the step's kind and the block's timestamp.
//! - Braavos: the restriction read's `get_deferred_remove_signers` must show nothing pending.
//! - After the review's estimate: the fee in fri within the account's cap, then the latest block
//!   (and, for Braavos, the delay at `latest`) for the moment a start can complete.
//!
//! Submit is held to the review's maximum fee and the cap. The plan neither waits for the
//! transaction nor re-reads the escape after it: the host's activity row follows it.

use super::escape::{
    self, braavos_delay, escape_state, guardian_backup, EscapeState, EscapeStatus, GuardianBackup,
};
use super::fees::{self, FeeQuote, FeeUnit};
use super::judge::{self, Answer, EstimateAnswer};
use super::plan::{Expect, Kind, Plan, PlanHost};
use super::plan_probe::{selector, Outcome, Probe};
use super::plan_review::with_reason;
use super::recovery::{Recovery, RecoveryRefusal, RecoveryReview};
use super::rpc_bodies;
use super::sign;
use super::types::{RpcPurpose, SendFailure, SendFailureCode as Code, SendStep};
use super::u256::U256;
use crate::Felt;
use serde_json::Value;

/// A recovery read after the plan's own account-state read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecoveryRead {
    Backup,
    Escape,
    Period,
    LastAttempt,
    AttemptBlock,
    /// Braavos's delay, at `latest`, after the estimate.
    Delay,
    /// The latest block's timestamp, after the estimate.
    Latest,
}

impl RecoveryRead {
    /// Whether the read is pinned to the account-state read's block (and re-pins on a miss).
    pub(crate) fn pinned(self) -> bool {
        !matches!(self, Self::Delay | Self::Latest)
    }
}

/// What a recovery gathers while it runs.
#[derive(Default)]
pub(crate) struct RecoveryWork {
    escape: Vec<Felt>,
    state: Option<EscapeState>,
    last_attempt: Felt,
    delay: u64,
    max_fee: U256,
    /// What the review stated, which Confirm acknowledges and submit is held to.
    review: Option<RecoveryReview>,
}

impl Plan {
    /// The recovery step this plan submits, if it is one.
    pub(crate) fn recovery(&self) -> Option<Recovery> {
        match &self.kind {
            Kind::Invoke(invoke) => invoke.recovery,
            _ => None,
        }
    }

    /// What the last review of a recovery stated; `None` for any other plan or before it.
    pub fn recovery_review(&self) -> Option<&RecoveryReview> {
        self.work.recovery.review.as_ref()
    }

    pub(super) fn refuse_recovery(&mut self, refusal: RecoveryRefusal) -> SendStep {
        self.refuse(SendFailure {
            code: Code::RecoveryRefused,
            hash: None,
            detail: Some(refusal.id().into()),
        })
    }

    /// `start`'s gate for a recovery, before any read: the account's family, then Ledger (the
    /// extension's order), then the batch must be exactly the step's own call from this account
    /// on its network. `None` lets it start; any other batch is checked by `invoke::check`.
    pub(super) fn recovery_gate(&mut self) -> Option<SendStep> {
        let step = self.recovery()?;
        if step.is_guardian() && !self.account.is_argent() {
            return Some(self.refuse_recovery(RecoveryRefusal::NotReady));
        }
        if !step.is_guardian() && !self.account.is_braavos() {
            return Some(self.refuse_recovery(RecoveryRefusal::NotBraavos));
        }
        if self.device.is_some() {
            return Some(self.refuse_recovery(RecoveryRefusal::Ledger));
        }
        let address = self.account.address;
        let exact = match &self.kind {
            Kind::Invoke(invoke) => {
                invoke.sender == address
                    && invoke.network == self.account.network
                    && step.matches(&address, invoke)
            }
            _ => false,
        };
        (!exact).then(|| self.fail(Code::PreparationUnavailable, None))
    }

    /// The account-state read concluded for a recovery: only a guardian, or a 2FA signer with no
    /// removal requested, goes on. An undeployed account has nothing to remove (the extension
    /// throws the node's own error there).
    pub(super) fn recovery_probed(
        &mut self,
        probe: Probe,
        step: Recovery,
        outcome: Outcome,
    ) -> SendStep {
        if !matches!(probe, Probe::Review | Probe::Submit) {
            return self.fail(Code::PreparationUnavailable, None);
        }
        let refusal = match outcome {
            Outcome::Deployed | Outcome::Undeployed if step.is_guardian() => {
                RecoveryRefusal::NoGuardian
            }
            Outcome::Deployed | Outcome::Undeployed => RecoveryRefusal::NoTwoFactor,
            Outcome::NodeError => return self.fail(Code::NodeError, None),
            Outcome::Unreadable => return self.fail(Code::PreparationUnavailable, None),
            Outcome::Refused(failure) => match failure.code {
                Code::AccountGuardianUnsupported if step.is_guardian() => {
                    return self.recovery_read(probe, RecoveryRead::Backup)
                }
                // The restriction read holds the expiry only of a requested removal.
                Code::BraavosStrongSigner if !step.is_guardian() => {
                    if self.work.expire_at == Felt::ZERO {
                        return self.dispatch(probe, Outcome::Deployed);
                    }
                    RecoveryRefusal::TwoFactorPending
                }
                Code::AccountOwnerMismatch => RecoveryRefusal::ArgentOwnerChanged,
                Code::AccountOwnerTypeUnsupported => RecoveryRefusal::ArgentOwnerType,
                Code::AccountClassUnrecognised | Code::AccountClassUnsupported => {
                    RecoveryRefusal::ArgentRelease
                }
                Code::BraavosOwnerMismatch => RecoveryRefusal::BraavosOwnerChanged,
                Code::BraavosClassUnrecognised => RecoveryRefusal::BraavosRelease,
                _ => RecoveryRefusal::Unrecoverable,
            },
        };
        self.refuse_recovery(refusal)
    }

    fn recovery_read(&mut self, probe: Probe, read: RecoveryRead) -> SendStep {
        let expect = Expect::Recovery(probe, read);
        let (address, block) = (self.account.address, self.work.block);
        let name = match (read, self.recovery()) {
            (RecoveryRead::Backup, _) => escape::GET_GUARDIAN_BACKUP,
            (RecoveryRead::Escape, _) => escape::GET_ESCAPE_AND_STATUS,
            (RecoveryRead::Period, _) => escape::GET_ESCAPE_SECURITY_PERIOD,
            (RecoveryRead::LastAttempt, Some(Recovery::GuardianStart)) => {
                escape::GET_LAST_OWNER_TRIGGER_ESCAPE_ATTEMPT
            }
            (RecoveryRead::LastAttempt, _) => escape::GET_LAST_OWNER_ESCAPE_ATTEMPT,
            (RecoveryRead::AttemptBlock, _) => {
                return self.rpc(expect, RpcPurpose::AccountSigner, false, |_, id| {
                    rpc_bodies::block_at(id, &block)
                })
            }
            (RecoveryRead::Delay, _) => {
                let delay = selector(escape::GET_EXECUTION_TIME_DELAY);
                return self.rpc(expect, RpcPurpose::AccountSigner, false, |_, id| {
                    rpc_bodies::call(id, &address, &delay, &[])
                });
            }
            (RecoveryRead::Latest, _) => {
                return self.rpc(expect, RpcPurpose::AccountSigner, false, |_, id| {
                    rpc_bodies::latest_block(id)
                })
            }
        };
        self.signer_read(expect, name)
    }

    /// A read that failed outright: the node's error, or no usable answer.
    fn recovery_lost(&mut self, node: bool) -> SendStep {
        let code = if node {
            Code::NodeError
        } else {
            Code::PreparationUnavailable
        };
        self.fail(code, None)
    }

    pub(crate) fn on_recovery_read(
        &mut self,
        probe: Probe,
        read: RecoveryRead,
        answer: Option<Answer>,
    ) -> SendStep {
        // A lost transport is retried by the extension, then thrown: never read as a refusal.
        if answer.is_none() {
            return self.fail(Code::NodeError, None);
        }
        let (felts, timestamp) = match read {
            RecoveryRead::AttemptBlock | RecoveryRead::Latest => {
                (Err(false), judge::block_timestamp(answer))
            }
            _ => (judge::call_felts(answer), Err(false)),
        };
        match read {
            RecoveryRead::Backup => match guardian_backup(felts.as_deref().ok()) {
                GuardianBackup::Absent => self.recovery_read(probe, RecoveryRead::Escape),
                GuardianBackup::Present => self.refuse_recovery(RecoveryRefusal::BackupPresent),
                GuardianBackup::Unknown => self.refuse_recovery(RecoveryRefusal::BackupUnchecked),
            },
            RecoveryRead::Escape => match felts {
                Ok(escape) => {
                    self.work.recovery.escape = escape;
                    self.recovery_read(probe, RecoveryRead::Period)
                }
                Err(node) => self.recovery_lost(node),
            },
            RecoveryRead::Period => match felts {
                Ok(period) => match escape_state(&self.work.recovery.escape, &period) {
                    Ok(state) => self.recovery_step(probe, state),
                    Err(error) => self.refuse_recovery(RecoveryRefusal::Escape(error)),
                },
                Err(node) => self.recovery_lost(node),
            },
            RecoveryRead::LastAttempt => match felts.ok().and_then(|f| f.first().copied()) {
                Some(last) => {
                    self.work.recovery.last_attempt = last;
                    self.recovery_read(probe, RecoveryRead::AttemptBlock)
                }
                None => self.refuse_recovery(RecoveryRefusal::EscapeLimitUnchecked),
            },
            RecoveryRead::AttemptBlock => match timestamp {
                Ok(now) => {
                    let allowed = escape::seconds(&self.work.recovery.last_attempt)
                        .and_then(|last| last.checked_add(escape::ESCAPE_ATTEMPT_INTERVAL))
                        .is_some_and(|limit| now > limit);
                    if !allowed {
                        return self.refuse_recovery(RecoveryRefusal::EscapeTooRecent);
                    }
                    self.dispatch(probe, Outcome::Deployed)
                }
                Err(node) => self.recovery_lost(node),
            },
            RecoveryRead::Delay => match felts.as_deref().map(braavos_delay) {
                Ok(Some(delay)) => {
                    self.work.recovery.delay = delay;
                    self.recovery_read(probe, RecoveryRead::Latest)
                }
                Ok(None) => self.fail(Code::PreparationUnavailable, None),
                Err(node) => self.recovery_lost(*node),
            },
            RecoveryRead::Latest => match timestamp {
                Ok(now) => self.recovery_started(now),
                Err(node) => self.recovery_lost(node),
            },
        }
    }

    /// `nextStep` and `confirmedStep`: the live step must be the plan's; a start at submit must
    /// cancel no escape but the one its review showed (kind and `ready_at`).
    fn recovery_step(&mut self, probe: Probe, state: EscapeState) -> SendStep {
        let live = match state.status {
            EscapeStatus::None | EscapeStatus::Expired => Recovery::GuardianStart,
            EscapeStatus::Ready => Recovery::GuardianComplete,
            EscapeStatus::Pending => return self.refuse_recovery(RecoveryRefusal::WaitingPeriod),
        };
        if Some(live) != self.recovery() {
            return self.refuse_recovery(RecoveryRefusal::StepChanged);
        }
        if let (Probe::Submit, Recovery::GuardianStart, Some(pending)) =
            (probe, live, state.pending_change)
        {
            let shown = self.work.recovery.review.and_then(|review| review.replaces);
            if shown != Some(pending) {
                return self.refuse_recovery(RecoveryRefusal::pending(pending.kind));
            }
        }
        self.work.recovery.state = Some(state);
        self.recovery_read(probe, RecoveryRead::LastAttempt)
    }

    /// A Braavos recovery's estimate is validated: its query hash is signed for real, at the
    /// nonce just read, as the extension's `krustyAccount` signs it. The hash carries the query
    /// version, so it can never be broadcast. `None` lets the estimate go.
    pub(super) fn sign_recovery_query(
        &mut self,
        host: &dyn PlanHost,
        renew: bool,
    ) -> Option<SendStep> {
        if self.recovery() != Some(Recovery::TwoFactor) {
            return None;
        }
        let calldata = self.invoke_calldata()?.to_vec();
        let (network, address) = (self.account.network, self.account.address);
        let hash = sign::invoke_query_hash(network, &address, &calldata, &self.work.nonce);
        match self.sign_renewing(host, &hash, renew) {
            Ok(signature) => {
                self.work.query_signature = Some(signature);
                None
            }
            Err(code) => Some(self.fail(code, None)),
        }
    }

    /// `recoveryFeeCeiling`: the review's estimate, in fri and within the cap, lifted by the
    /// reviewed headroom and capped. Then what the confirmation states.
    pub(super) fn recovery_estimated(&mut self, answer: Option<Answer>) -> SendStep {
        let Some(step) = self.recovery() else {
            return self.fail(Code::PreparationUnavailable, None);
        };
        let reason = judge::node_reason(&answer);
        let entries = match judge::estimate(answer) {
            EstimateAnswer::Entries(entries) => entries,
            EstimateAnswer::NodeError => {
                return with_reason(self.fail(Code::NodeError, None), reason)
            }
            EstimateAnswer::Unreadable => return self.fail(Code::PreparationUnavailable, None),
        };
        let margin = self.policy.fee_margin_percent;
        let quote = entries
            .first()
            .and_then(|entry| fees::quote(entry, margin).ok())
            .map(|(_, quote)| quote)
            .filter(|quote| quote.unit == FeeUnit::Fri);
        let Some(quote) = quote else {
            return self.refuse_recovery(RecoveryRefusal::FeeUnreadable);
        };
        let cap = step.cap();
        if quote.spend > cap {
            return self.refuse_recovery(RecoveryRefusal::FeeOverCap);
        }
        let headroom = self.policy.reviewed_fee_headroom;
        let lifted = quote
            .spend
            .checked_mul_small(headroom.numerator)
            .and_then(|spend| spend.checked_div_rem_small(headroom.denominator));
        let Some((lifted, _)) = lifted else {
            return self.refuse_recovery(RecoveryRefusal::FeeUnreadable);
        };
        self.work.fee = Some(quote);
        self.work.recovery.max_fee = lifted.min(cap);
        match (step, self.work.recovery.state) {
            (Recovery::GuardianComplete, Some(state)) => match (state.ready_at, state.expires_at) {
                (Some(ready_at), Some(expires_at)) => {
                    self.recovery_reviewed(ready_at, Some(expires_at), None)
                }
                _ => self.fail(Code::PreparationUnavailable, None),
            },
            (Recovery::GuardianComplete, None) => self.fail(Code::PreparationUnavailable, None),
            (Recovery::GuardianStart, _) => self.recovery_read(Probe::Review, RecoveryRead::Latest),
            (Recovery::TwoFactor, _) => self.recovery_read(Probe::Review, RecoveryRead::Delay),
        }
    }

    /// A start's window from the latest block: a guardian escape is ready after its security
    /// period and expires one period later; a 2FA removal takes effect after the delay.
    fn recovery_started(&mut self, now: u64) -> SendStep {
        let state = self.work.recovery.state;
        let reviewed = match (self.recovery(), state) {
            (Some(Recovery::GuardianStart), Some(state)) => {
                let period = state.security_period;
                now.checked_add(period).and_then(|ready_at| {
                    let expires_at = ready_at.checked_add(period)?;
                    Some((ready_at, Some(expires_at), state.pending_change))
                })
            }
            (Some(Recovery::TwoFactor), _) => now
                .checked_add(self.work.recovery.delay)
                .map(|ready_at| (ready_at, None, None)),
            _ => None,
        };
        match reviewed {
            Some((ready_at, expires_at, replaces)) => {
                self.recovery_reviewed(ready_at, expires_at, replaces)
            }
            None => self.fail(Code::PreparationUnavailable, None),
        }
    }

    fn recovery_reviewed(
        &mut self,
        ready_at: u64,
        expires_at: Option<u64>,
        replaces: Option<escape::PendingChange>,
    ) -> SendStep {
        let Some(step) = self.recovery() else {
            return self.fail(Code::PreparationUnavailable, None);
        };
        self.work.recovery.review = Some(RecoveryReview {
            step,
            ready_at,
            expires_at,
            replaces,
            max_fee: self.work.recovery.max_fee,
        });
        self.review()
    }

    /// A recovery's submit is held to the maximum its review stated (`recovery_fee_changed`
    /// checks it first), not to the estimate under it; `None` for any other plan.
    pub(super) fn recovery_ceiling(&self) -> Option<FeeQuote> {
        self.recovery()?;
        let review = self.work.recovery.review.as_ref()?;
        Some(FeeQuote {
            spend: review.max_fee,
            unit: FeeUnit::Fri,
        })
    }

    /// `requireWithinReviewedRecoveryFee`: the submit's estimate must be in fri, within the
    /// review's maximum and within the cap. `false` for any other plan, and for an answer with no
    /// entry (the plan's own estimate judge refuses it).
    pub(super) fn recovery_fee_changed(&self, answer: &Option<Answer>) -> bool {
        let Some(step) = self.recovery() else {
            return false;
        };
        let Some(Answer::Result(Value::Array(entries))) = answer else {
            return false;
        };
        let Some(entry) = entries.first() else {
            return false;
        };
        let ceiling = self.work.recovery.review.map(|review| review.max_fee);
        match (fees::quote(entry, self.policy.fee_margin_percent), ceiling) {
            (Ok((_, quote)), Some(ceiling)) => {
                quote.unit != FeeUnit::Fri || quote.spend > ceiling || quote.spend > step.cap()
            }
            _ => true,
        }
    }
}
