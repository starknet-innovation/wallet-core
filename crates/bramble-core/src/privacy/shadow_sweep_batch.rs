//! The sweep's batch, its refusals and its UniFFI shapes (`shadow_sweep`).

use wallet_core::privacy::proof::{CollectPolicy, ReviewedAction};
use wallet_core::Felt;

use crate::dapp::strk20_batch::{self, Shape};
use crate::dapp::strk20_invoke_request::InvokeRequest;
use crate::felt;
use crate::portfolio::model::TokenConfig;
use crate::privacy::private_invoke::{Strk20InvokeFee, Strk20RelayRequest};
use crate::privacy::proof_steps::Strk20ProofStep;
use crate::privacy::shadow_balances::Strk20ShadowBalances;
use crate::privacy::types::PrivacyStep;
use crate::rpc_request::RpcRequest;

/// `SHADOW_ACCOUNT_HOLDS_NO_TRACKED_TOKEN`.
pub(crate) const HOLDS_NO_TRACKED_TOKEN: &str = "shadow account holds no tracked token";
/// `SHADOW_SWEEP_BREAKS_BATCH_RULE`.
pub(crate) const BREAKS_BATCH_RULE: &str = "shadow sweep batch breaks a batch rule";
/// The privacy service's refusal of a relay fee the private balance cannot pay.
pub(crate) const INSUFFICIENT_PRIVATE_BALANCE: &str = "insufficient private balance";
/// `prepareShadowSweep`'s answer for an account that is not registered.
pub(crate) const NOT_REGISTERED: &str = "Activate private balances before sending privately";
/// The sweep route's fallback for any failure without a reviewed message of its own.
pub(crate) const PREPARATION_FAILED: &str = "Shadow account sweep preparation failed";
/// The sweep route's malformed-request answer.
pub(crate) const INVALID_REQUEST: &str = "Invalid shadow account sweep request";

/// The sweep batch (`shadowSweepActions`): an `OPEN` transfer to `owner` per held token, in
/// tracked order, then one call-less shadow invoke under `label` at `nonce`. Its `dapp_name` is
/// the placeholder `PrivateInvoke` binds to the verified origin's scope. A batch the site rules
/// refuse (two tracked tokens at one address) is `BREAKS_BATCH_RULE`.
pub(crate) fn sweep_request(
    owner: Felt,
    tokens: &[Felt],
    label: &str,
    nonce: Felt,
) -> Result<InvokeRequest, &'static str> {
    let shapes: Vec<Shape> = tokens
        .iter()
        .map(|&token| Shape::Transfer { token, open: true })
        .chain([Shape::Shadow {
            selector: false,
            nonce,
        }])
        .collect();
    if strk20_batch::refusal(&shapes).is_some() {
        return Err(BREAKS_BATCH_RULE);
    }
    let actions = tokens
        .iter()
        .map(|&token| ReviewedAction::OpenTransfer {
            token,
            recipient: owner,
        })
        .chain([ReviewedAction::ShadowInvoke {
            dapp_name: Felt::ZERO,
            nonce,
            calls: Vec::new(),
            collect: CollectPolicy::All,
        }])
        .collect();
    Ok(InvokeRequest {
        shadow: Some((label.to_owned(), nonce)),
        actions,
    })
}

/// The tracked tokens the shadow account at `nonce` holds, in the read's (tracked) order.
pub(super) fn held(
    balances: &Strk20ShadowBalances,
    nonce: Felt,
    tokens: &[TokenConfig],
) -> Vec<TokenConfig> {
    let shadow = balances
        .accounts
        .iter()
        .find(|entry| felt::parse(&entry.nonce) == Some(nonce));
    shadow
        .into_iter()
        .flat_map(|entry| &entry.balances)
        .filter_map(|balance| tokens.iter().find(|t| t.id == balance.token_id).cloned())
        .collect()
}

/// What the person reviews (`strk20Review.shadow.*` and the relay line's facts).
#[derive(uniffi::Record)]
pub struct Strk20ShadowSweepReview {
    pub account_id: String,
    /// `activityOrigin`: the site the shadow account belongs to.
    pub origin: String,
    pub label: String,
    /// Decimal, as the review shows it.
    pub nonce: String,
    /// Padded, as `addressText` spells it.
    pub anonymizer: String,
    /// The held tokens' symbols, in the batch's order.
    pub tokens: Vec<String>,
    /// The relay fee, taken from the private STRK balance.
    pub fee: Strk20InvokeFee,
}

/// What the host does next for a sweep.
#[derive(uniffi::Enum)]
pub enum Strk20ShadowSweepStep {
    /// Wait `delay_ms`, POST every request to the account's network RPC endpoint at once, and pass
    /// every reply to `answer_shadow_read` (a failed POST left out).
    ShadowRead {
        requests: Vec<RpcRequest>,
        delay_ms: u64,
    },
    /// The private balance read, driven as a `PrivacyReadPlan` step; reply through `advance`.
    /// The discovery body may carry the viewing key.
    BalanceRead { step: PrivacyStep, deadline_ms: u64 },
    /// A proof step, as `Strk20ProofSession`'s; reply through `advance`.
    Prepare { step: Strk20ProofStep },
    /// POST once with redirects, retries, caching and logging off; reply through `advance`.
    RelayQuote { request: Strk20RelayRequest },
    /// Show this exact sweep and fee, then `confirm` once.
    Review { review: Strk20ShadowSweepReview },
    /// The claim is durable. POST at most once; a lost reply is an unknown outcome.
    RelayExecute { request: Strk20RelayRequest },
    /// Terminal: the relay's transaction hash; the activity row is written.
    Submitted { transaction_hash: String },
    /// Terminal: the relay write's outcome is unknown; the journal stays active.
    OutcomeUnknown,
    /// Terminal: the extension's text where it has one.
    Failed { error: String },
}
