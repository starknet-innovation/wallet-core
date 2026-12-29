//! `PlanHost`: what a plan borrows from the wallet behind it on every `advance`.

use super::fees::TransactionFee;
use super::judge::{Observation, TxStatus};
use super::receipt_events::ReceiptEvent;
use super::types::{PendingRecord, SignRefusal};
use crate::allowances::calls::AllowanceChange;
use crate::kms::StarkSignature;
use crate::Felt;

/// What `PlanHost::record_pending` found for a write's hash.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PendingRow {
    /// This call wrote the row, so the plan may drop it.
    Created,
    /// A row already held the hash: an earlier send signed the same transaction, and that copy may
    /// be on chain whatever becomes of this one.
    Existing,
    /// No row was found and none could be saved.
    #[default]
    Unsaved,
}

/// The wallet behind a plan: its session, its key custody for the plan's account, and its
/// activity log. Lent to every `advance`, so a plan holds no reference to the wallet.
pub trait PlanHost {
    /// Whether the session the plan was prepared in is still current. Checked at Confirm.
    fn session_current(&self) -> bool;
    /// Signs `hash` with the plan's account key, still under that session. `renew` is false for
    /// a review's signature (Braavos's deployment estimate), which must not renew an idle timer.
    fn sign(&self, hash: &Felt, renew: bool) -> Result<StarkSignature, SignRefusal>;
    /// The bare post-quantum signature of `hash` by a protected account's signer (P18), under
    /// the same session and `renew` rule as `sign`. The plan checks it against the signer's key
    /// before using it. A host whose accounts are never protected keeps the refusal.
    fn sign_pq(&self, _hash: &Felt, _renew: bool) -> Result<Vec<Felt>, SignRefusal> {
        Err(SignRefusal::Failed)
    }
    /// Persists a pending record before its signed write leaves the core. Best effort: a failure
    /// never blocks or rewrites a send. The plan never removes one: whatever the node answers, a
    /// signed write may land, so the record settles only through `observe`, unless the wallet
    /// gateway refused the write before forwarding it (`drop_pending`). A row that already holds
    /// the hash is kept as it is; the check and the write are one step under the log's lock.
    fn record_pending(&self, record: PendingRecord) -> PendingRow;
    /// Removes the pending record for `hash`, which this plan `Created`: the wallet gateway refused
    /// its write before any node saw it, so it cannot land. Best effort; a host that keeps it lets
    /// it retire.
    fn drop_pending(&self, _hash: &Felt) {}
    /// Files a batch's allowance changes under `hash`, once, when its write may be on chain (any
    /// answer but a node's refusal: `recordApproveAllowances`). Best effort.
    fn record_allowances(&self, hash: &Felt, changes: &[AllowanceChange]);
    /// Merges a status observation into the record for `hash`; its settled status, if recorded.
    fn observe(&self, hash: &Felt, observation: Observation) -> Option<TxStatus>;
    /// Whether the record for `hash` still wants the fee its receipt reports (`wantsFee`: this
    /// wallet's row, no fee yet, an outcome with a receipt). A host that keeps no fee says no.
    fn wants_fee(&self, _hash: &Felt) -> bool {
        false
    }
    /// Records the receipt's fee on the record for `hash`. Best effort, like `record_pending`.
    fn record_fee(&self, _hash: &Felt, _fee: &TransactionFee) {}
    /// Whether the record for `hash` still wants its gasless charge read (`wantsChargedFee`: this
    /// wallet's gasless row, accepted, its receipt not read yet). A host that keeps none says no.
    fn wants_charged_fee(&self, _hash: &Felt) -> bool {
        false
    }
    /// Hands the record for `hash` its receipt's events (`receipt_events`, the receipt found and
    /// its own), to record what they prove it was charged and mark it read. Best effort.
    fn record_charged_fee(&self, _hash: &Felt, _events: &[ReceiptEvent]) {}
    /// The explorer page for a transaction hash, if the wallet has one for the plan's network.
    fn explorer_url(&self, hash: &str) -> Option<String>;
    /// What a proof plan's maturity store needs (`plan_proof`); `None` refuses such a plan.
    fn maturity(&self) -> Option<super::maturity::MaturityHost<'_>> {
        None
    }
    /// Whether a sponsored deployment attempt holds this account (audit A17's hold,
    /// `guardDeployments`): its deploy routes then refuse with `DeploymentInProgress` before
    /// anything of the deployment is sent or signed. Asked only once the plan has read the
    /// account undeployed. A host with no sponsored deployments says no.
    fn deployment_held(&self) -> bool {
        false
    }
}
