//! `TransferPlan`'s driving exports: `advance`, and the reads a host may post early
//! (`wallet_core::send::plan_ahead`). `advance` alone drives a plan one request at a time.

use super::plan::TransferPlan;
use super::types::{SendError, SendStep, StepReply};
use crate::privacy::maturity;
use crate::rpc_request::{RpcRequest, RpcResponse};
use wallet_core::send::plan::PlanHost;

#[uniffi::export]
impl TransferPlan {
    /// Feeds the last reply and returns the next thing the host must do. A reply whose id is not
    /// the one outstanding, or a reply kind the current step does not expect, returns
    /// `OutOfOrder` and closes the plan (fail closed). A `Failed` step also closes it.
    // An error never means "nothing was sent": `interrupted_failure` says whether a signed write
    // left (the hosts call it on every error; `transactions_lifecycle.rs` pins it).
    pub fn advance(&self, reply: StepReply) -> Result<SendStep, SendError> {
        self.advance_with(reply, Vec::new())
    }

    /// Optional, after an `Rpc` step: the reads the plan will most likely ask for next, to POST
    /// at the same time as that step and to the same endpoint, never to another one. While no
    /// endpoint has proved the chain, use only replies from the one that then does. Give the
    /// replies to `advance_with` beside the step's own; leave out any that failed, and the plan
    /// asks for it again as a step.
    pub fn read_ahead(&self) -> Vec<RpcRequest> {
        self.lock_plan().read_ahead()
    }

    /// `advance`, with the replies to `read_ahead`'s requests. They are judged in the order the
    /// plan asks for them; one it does not ask for is dropped. A reply `read_ahead` did not offer
    /// returns `OutOfOrder` and closes the plan.
    pub fn advance_with(
        &self,
        reply: StepReply,
        reads: Vec<RpcResponse>,
    ) -> Result<SendStep, SendError> {
        let _maturity = self.maturity.as_ref().map(|_| maturity::lock_file());
        let mut plan = self.lock_plan();
        if self.core.upgrade().is_none() {
            plan.close();
            return Err(SendError::PlanClosed);
        }
        if self.maturity.is_some() && !self.session_current() {
            plan.close();
            return Err(SendError::Locked);
        }
        plan.advance_with(self, reply, reads)
            .map_err(SendError::from)
    }
}
