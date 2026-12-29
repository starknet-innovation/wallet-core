//! What a `Plan` gathers while it runs, reset when it starts again.

use super::fees::FeeQuote;
use super::judge;
use crate::Felt;

impl super::types::StepReply {
    /// `Rpc` with no HTTP status or URL: a reply no 429 or gateway rule applies to.
    pub fn rpc(id: u64, body: String, now_ms: u64) -> Self {
        Self::Rpc {
            id,
            body,
            now_ms,
            status: None,
            url: None,
        }
    }
}

/// Values gathered while the plan runs.
#[derive(Default)]
pub(crate) struct Work {
    pub now_ms: u64,
    pub next_id: u64,
    /// The reads offered beside the outstanding step (`plan_ahead`), for one `advance`.
    pub ahead: Vec<super::plan_ahead::Ahead>,
    /// Review: `Some(deployed)` once `ClassHashAt` answered.
    pub deployed: Option<bool>,
    pub nonce: Felt,
    /// The accepted block the current account-state reads are pinned to.
    pub block: Felt,
    /// `get_owner`, held until `get_owner_type` answers (the extension reads both at once).
    pub owner: Option<judge::CallAnswer>,
    /// Braavos: when the requested 2FA removal expires, held until the block's timestamp answers.
    pub expire_at: Felt,
    /// An Argent multisig invoke: the chain refused one signature (`MultisigAuthorityChanged`).
    pub multisig_changed: bool,
    /// The code of the `Failed` step the plan stopped on (`Plan::failure`).
    pub failure: Option<super::types::SendFailureCode>,
    pub fee: Option<FeeQuote>,
    /// The node's reason for refusing the review's fee estimate (`feeRejection`), if it gave one.
    pub fee_rejection: Option<String>,
    pub deploy_fee: Option<FeeQuote>,
    pub requires_deployment: bool,
    pub already_deployed: bool,
    pub reviewed_fee: Option<FeeQuote>,
    pub reviewed_deploy_fee: Option<FeeQuote>,
    pub submit_deployed: bool,
    /// Signed deploy hash retained for standalone confirmation and interruption reporting.
    pub deploy_hash: Option<Felt>,
    /// Re-pins used for the account-state read in progress (`atAcceptedBlock`, three tries).
    pub pin_attempts: u8,
    /// Signed invoke hash retained for confirmation and interruption reporting.
    pub invoke_hash: Option<Felt>,
    /// What recording the last signed write's pending row found (`persist_pending`).
    pub pending_row: super::plan_host::PendingRow,
    /// Whether the node accepted the invoke write.
    pub invoke_accepted: bool,
    /// `Kind::Authorize`: the live account accepts this wallet's signature.
    pub authorized: bool,
    pub checkpoint: usize,
    /// A proof-bearing batch's claim on its scope and wait, from `Confirm` (`plan_proof`).
    pub proof: Option<Box<super::plan_proof::ProofWork>>,
    /// A recovery's reads and review (`plan_probe_recovery`).
    pub recovery: super::plan_probe_recovery::RecoveryWork,
    /// A Braavos recovery's signature over the estimate's query hash (`plan_probe_recovery`).
    pub query_signature: Option<Vec<Felt>>,
}
