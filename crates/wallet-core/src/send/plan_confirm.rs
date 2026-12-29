//! The confirmation half of a plan: after a write, the checkpoints that follow its hash
//! (`tx-reconcile.ts`'s status reads, and the receipt's fee once it settles), the `Finished` step,
//! and what a closed plan ended on.

use super::judge::{self, Answer, Observation, TxStatus};
use super::plan::{AfterWait, Expect, Kind, Plan, PlanHost, Stage};
use super::rpc_bodies;
use super::types::{RpcPurpose, SendFailureCode as Code, SendStep};
use crate::{felt, Felt};

impl Plan {
    /// The invoke's hash once the node accepted its write (`Broadcast`), for a dapp's
    /// `transaction_hash`; `None` before, or for a write that was not accepted.
    pub fn accepted_invoke(&self) -> Option<Felt> {
        self.work.invoke_hash.filter(|_| self.work.invoke_accepted)
    }

    /// Whether the plan has ended without a transaction to follow (refused, failed, closed).
    pub fn is_closed(&self) -> bool {
        matches!(self.stage, Stage::Closed)
    }

    /// The code of the `Failed` step a closed plan stopped on; `None` while it runs, or when it
    /// was closed without one (the person backed out, a lock or an error from `advance`). A
    /// dapp's invoke tells a node's refusal (`NodeError`) from a cancel by it (audit A12).
    pub fn failure(&self) -> Option<Code> {
        self.work.failure.filter(|_| self.is_closed())
    }

    /// The hash the confirmation checkpoints follow.
    pub(crate) fn target_hash(&self) -> Option<Felt> {
        match self.kind {
            Kind::Transfer(_) | Kind::Invoke(_) => self.work.invoke_hash,
            Kind::Deployment => self.work.deploy_hash,
            Kind::Refresh { hash } => Some(hash),
            Kind::Authorize => None,
        }
    }

    pub(crate) fn finish(&mut self, host: &dyn PlanHost, status: TxStatus, hash: Felt) -> SendStep {
        self.stage = Stage::Finished(status);
        let hash = felt::canonical(&hash);
        SendStep::Finished {
            status,
            explorer_url: host.explorer_url(&hash),
            hash,
        }
    }

    /// Starts (or restarts) the confirmation checkpoints at `index`.
    pub(crate) fn checkpoint(&mut self, host: &dyn PlanHost, index: usize) -> SendStep {
        let Some(hash) = self.target_hash() else {
            return self.fail(Code::SubmissionIndeterminate, None);
        };
        match self.policy.confirmation_delays_ms.get(index) {
            Some(delay) => {
                self.work.checkpoint = index;
                self.wait(*delay, AfterWait::Checkpoint)
            }
            None => self.finish(host, TxStatus::Pending, hash),
        }
    }

    pub(super) fn on_confirm_status(
        &mut self,
        host: &dyn PlanHost,
        expect: Expect,
        answer: Option<Answer>,
    ) -> SendStep {
        let Some(hash) = self.target_hash() else {
            return self.fail(Code::SubmissionIndeterminate, None);
        };
        let observation = judge::status(answer);
        let Ok(recorded) = host.try_observe(&hash, observation) else {
            // Keep the hash for a later refresh. The signed transaction may already have landed.
            return self.fail(Code::SubmissionIndeterminate, Some(hash));
        };
        let status = recorded.unwrap_or(match observation {
            Observation::Found { status, .. } => status,
            _ => TxStatus::Pending,
        });
        if expect == Expect::RefreshStatus || status != TxStatus::Pending {
            // `tx-reconcile.ts`: a record that settled with a receipt reads its fee once, and an
            // accepted gasless one its charge (A21), in the same pass as the status, both from one
            // receipt; a failed read records nothing and settles the same.
            let fee =
                matches!(status, TxStatus::Accepted | TxStatus::Reverted) && host.wants_fee(&hash);
            if fee || (status == TxStatus::Accepted && host.wants_charged_fee(&hash)) {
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
}
