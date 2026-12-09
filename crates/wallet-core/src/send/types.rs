//! The plan's vocabulary. Every error and failure is a fixed variant: none carries a recipient,
//! an amount or key material. The one piece of node text is the node's own reason for a refusal
//! (`node_rejection`, audit A12: a short limit or fee sentence, never contract-written `data`),
//! carried as a `NodeError` failure's `detail` and a review's `fee_rejection` for the person to
//! read; it is not a secret, but hosts show it and do not log it.

use super::calls::{self, ReviewFlag, SendAmountError};
use super::fees::{FeeAmount, Headroom};
use super::invoke::{ActivityAsset, Invoke};
use super::judge::TxStatus;
use super::sign::Deployment;
use super::u256::U256;
use crate::kms::NetworkId;
use crate::ledger::TransportFailure;
use crate::Felt;

/// What a `getClassHashAt` answer says about an account contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentState {
    Deployed,
    Undeployed,
    Unknown,
}

/// Whether the account's STRK covers the fee (and the amount, when STRK is sent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeAffordability {
    Sufficient,
    Insufficient,
    Unknown,
}

/// Everything the review screen shows, derived from the one stored call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferReview {
    /// The verifier's summary, e.g. "Send 1.5 STRK to 0x03fa…41a3", or "Deploy account contract".
    pub summary: String,
    pub recipient: String,
    pub recipient_short: String,
    pub amount_display: String,
    pub token_symbol: String,
    pub fee: Option<FeeAmount>,
    pub fee_estimate_failed: bool,
    /// The node's own reason for refusing the fee estimate (`node_rejection`), shown as
    /// `network_rejection_message`; node text, never in a log.
    pub fee_rejection: Option<String>,
    pub deployment_fee: Option<FeeAmount>,
    pub deployment_fee_estimate_failed: bool,
    pub requires_deployment: bool,
    pub already_deployed: bool,
    pub affordability: FeeAffordability,
    pub flags: Vec<ReviewFlag>,
    pub can_confirm: bool,
    /// The submit's re-estimate came back above the fee last confirmed: nothing was signed, and
    /// this review shows the higher fee to confirm again ("The fee went up").
    pub fee_increased: bool,
}

/// What a JSON-RPC step is for; the host uses it only for progress copy and to refuse redirects
/// on writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcPurpose {
    ChainId,
    ClassHashAt,
    Nonce,
    EstimateFee,
    EstimateDeploymentFee,
    AddDeployAccount,
    AddInvoke,
    TransactionStatus,
    TransactionReceipt,
    /// Ready and Braavos: `starknet_blockHashAndNumber`, the block the account-state reads are
    /// pinned to; a proof-bearing batch: `starknet_blockNumber`, its proving-block wait, and the
    /// block and pool-storage reads that resolve a prior write.
    AcceptedBlock,
    /// Ready and Braavos: a read of the account's signer state at that block, or the block's
    /// own timestamp.
    AccountSigner,
}

/// The next thing the host must do for a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendStep {
    /// POST `body` to the plan's endpoint and reply with `StepReply::Rpc` (same `id`) or
    /// `StepReply::TransportFailure`. A write is sent exactly once and never redirected.
    Rpc {
        id: u64,
        body: String,
        purpose: RpcPurpose,
        is_write: bool,
    },
    /// Wait, then reply `WaitElapsed`.
    Wait { delay_ms: u32 },
    /// A Ledger account (`Plan::with_device`): send `apdu` to the account's device and reply
    /// `Device` with its answer, or `DeviceFailure` with what the transport reported.
    /// The signing hash and account address are padded hex, available from the first APDU.
    Device {
        apdu: Vec<u8>,
        signing_hash: String,
        account_address: String,
        ledger_index: u32,
    },
    /// The device refused (`reason` is the extension's rejection code: `device-locked`,
    /// `wrong-device`, ...). Nothing was signed. Reply `RetryDevice` once the person has fixed
    /// it, to sign the same transaction again, or close the plan.
    DeviceRetry { reason: String },
    /// Show `Plan::current_review`; reply `Confirm` or `RetryEstimate`.
    Review,
    /// The node accepted the transaction; reply `Proceed` to confirm it on chain.
    Broadcast { hash: String },
    /// Terminal for now; `CheckAgain` re-runs the checkpoints from `Pending`.
    Finished {
        status: TxStatus,
        hash: String,
        explorer_url: Option<String>,
    },
    /// Terminal. The plan is closed.
    Failed { failure: SendFailure },
}

/// What the host reports back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepReply {
    Start,
    /// A reply read in full. On a write, report any HTTP status this way, with `status` and the
    /// `url` POSTed to: a 429, or the gateway's coded refusal from its own host, proves nothing
    /// was sent (`judge::write_refusal`); `None` applies neither rule.
    Rpc {
        id: u64,
        body: String,
        now_ms: u64,
        status: Option<u16>,
        url: Option<String>,
    },
    TransportFailure {
        id: u64,
        now_ms: u64,
    },
    WaitElapsed,
    RetryEstimate,
    Confirm,
    Proceed,
    CheckAgain,
    /// The device's answer to the last `SendStep::Device`: its data, then the status word.
    Device {
        reply: Vec<u8>,
    },
    DeviceFailure {
        failure: TransportFailure,
    },
    /// After `SendStep::DeviceRetry`: sign on the device again.
    RetryDevice,
}

/// Refusals raised synchronously by `Plan::advance`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    #[error("reply out of order")]
    OutOfOrder,
    #[error("plan closed")]
    PlanClosed,
}

/// Why a plan ended without a confirmed transaction. A wallet maps each code to its copy (the
/// extension's is `extension-transactions-copy.json`, `failures`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendFailureCode {
    ReviewedFeeExceeded,
    ReviewedFeeRequired,
    ReviewedDeploymentFeeExceeded,
    ReviewedDeploymentFeeRequired,
    PoisonedRecipient,
    WrongChain,
    PreparationUnavailable,
    HashMismatch,
    SubmissionIndeterminate,
    DeploymentStatusUnknown,
    DeploymentUnconfirmed,
    DeploymentThenInvokeUnconfirmed,
    AutoDeploymentFailed,
    /// A sponsored deployment attempt holds the account (audit A17): nothing was sent. The
    /// extension's "Deploying your account. This can take a few minutes."
    DeploymentInProgress,
    AlreadyDeployed,
    BoundsOutOfRange,
    UnrecognisedFeeUnit,
    NodeError,
    Locked,
    /// The host failed to sign, or signed under a key that is not the account's.
    SigningFailed,
    /// A Ledger account's device returned a signature that did not verify against the account's
    /// key (`detail`: `signature-verify-failed`). Nothing was written.
    DeviceRefused,
    /// Ready: the account runs an Argent class this wallet does not recognise.
    AccountClassUnrecognised,
    /// Ready: the account runs an Argent class whose authorization this wallet does not produce
    /// (an un-upgraded 0.3.x account); `detail` names the class.
    AccountClassUnsupported,
    /// Ready: the account is not deployed and its class is not the release this wallet deploys.
    AccountNotDeployable,
    /// Ready: the deployed account's owner is not this wallet's signer.
    AccountOwnerMismatch,
    /// Ready: the deployed account's owner is not a Starknet signer.
    AccountOwnerTypeUnsupported,
    /// Ready: the deployed account has a guardian, a second approver the phrase cannot supply.
    AccountGuardianUnsupported,
    /// Braavos: an undeployed account deploys only through its own reviewed deployment, never
    /// inside a send.
    BraavosDeployFirst,
    /// Braavos: the account is not deployed and its class is not the one this wallet deploys.
    BraavosNotDeployable,
    /// Braavos: the account runs a class that is not an implementation this wallet signs for.
    BraavosClassUnrecognised,
    /// Braavos: this wallet's key is not the account's first Stark signer.
    BraavosOwnerMismatch,
    /// Braavos: `get_signers` did not parse as three length-prefixed signer lists.
    BraavosSignerListMalformed,
    /// Braavos: a 2FA signer is active (its removal, if requested, has not expired).
    BraavosStrongSigner,
    /// Argent multisig invoke: at the pinned block the threshold is not 1, or this wallet's
    /// member is not one of its signers, so one signature would not authorise it.
    MultisigAuthorityChanged,
    /// The wallet gateway refused the write before forwarding it: nothing was submitted, no
    /// pending record is kept. `detail` is its code, shown as `judge::gateway_refusal_message`.
    GatewayRefused,
    /// A recovery (audit A14b) the account or the review refused before anything was signed:
    /// `detail` is the closed reason id, `recovery::RecoveryRefusal::from_id`.
    RecoveryRefused,
}

/// A failure, with the hash of what was signed and handed to the node: a write whose reply was
/// ambiguous or an error, or, once a transfer's deployment was accepted, that deployment (the
/// invoke's own record stays with the host). `None` only when nothing signed left the core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendFailure {
    pub code: SendFailureCode,
    pub hash: Option<String>,
    /// The class label an `AccountClassUnsupported` refusal names (the extension's `{label}`,
    /// e.g. "argent 0.3.1"), the device's rejection code when the device ended the plan, the
    /// gateway's code for `GatewayRefused`, or the node's own reason for `NodeError`
    /// (`node_rejection`; shown through `network_rejection_message`).
    pub detail: Option<String>,
}

/// The result of asking to stop a send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendCancelOutcome {
    /// The user stopped the send before a write was handed out.
    Cancelled,
    /// A write was already handed out. Its activity remains available for reconciliation.
    Interrupted { failure: SendFailure },
    /// There is no cancellable send in progress.
    Inactive,
}

/// A wallet's send numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Added to every estimated amount and price before signing (starknet.js's overhead).
    pub fee_margin_percent: u32,
    /// How far above its estimate a recovery's review states its maximum fee. Every other submit
    /// is held to the reviewed fee itself (`fees::NO_HEADROOM`, audit L7).
    pub reviewed_fee_headroom: Headroom,
    /// When to read a broadcast transaction's status, as delays between reads.
    pub confirmation_delays_ms: &'static [u32],
    /// The most calls one batch (`Kind::Invoke`) may carry.
    pub max_invoke_calls: usize,
    /// The most calldata felts one call in a batch may carry.
    pub max_call_calldata_felts: usize,
    /// The wallet gateway's hosts, the only ones whose coded refusal counts (`write_refusal`).
    pub gateway_hosts: &'static [&'static str],
}

/// One Argent class the wallet knows, from its catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgentClass {
    pub class_hash: Felt,
    /// Diagnostic label, e.g. "argent 0.3.1", named by `AccountClassUnsupported`.
    pub label: String,
    /// Whether its authorization is the signer array this wallet produces.
    pub signer_array: bool,
}

/// How the account authorises a transaction (`authorizationShape` in the extension's
/// `account-families.ts`), with the catalog data its account-state reads check against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authorization {
    /// OpenZeppelin: a bare `[r, s]`; estimates skip validation.
    StarkPair,
    /// Ready (Argent 0.4): one `Signer::Starknet` in a signer array, `[1, 0, public_key, r, s]`;
    /// estimates validate a query signature of the same shape, and the account's class and signer
    /// are read at one accepted block before anything is estimated or signed. A deployed account
    /// must run one of `classes` whose authorization is the signer array.
    ArgentSignerArray { classes: Vec<ArgentClass> },
    /// Braavos: a bare `[r, s]`, but the account's class (one of `signing_classes`) and signers
    /// are read at one accepted block first, and its deployment carries the extended
    /// authorization installing `implementation`.
    Braavos {
        signing_classes: Vec<Felt>,
        implementation: Felt,
    },
    /// Argent Multisig 0.2. One member, `Account::public_key`, signs as `[1, 0, public_key, r, s]`
    /// (`serializeArgentMultisigDeploySignature`), and the estimate validates a query signature
    /// of that shape over `query_signer`, the first signer in GUID order (`argentQueryAccount`).
    /// Its deployment (`send::multisig_deploy`) reads the class at `latest`: deployed means
    /// running exactly `class_hash`, and any other class is refused. An invoke
    /// (`submitArgentMultisigDappInvoke`) is one member's signature, so it is only ever signed
    /// once the class, a threshold of exactly 1 and the member's GUID among the signers are read
    /// at one accepted block (`plan_probe_multisig`), at review and again before signing; it
    /// never deploys the account. `signer_guids` is the stored signer set, which the chain's must
    /// equal for an invoke (`freshSignerConfig`); empty, an invoke always refuses.
    ArgentMultisig {
        class_hash: Felt,
        query_signer: Felt,
        signer_guids: Vec<Felt>,
    },
}

/// The acting account, as the wallet stored it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub network: NetworkId,
    pub address: Felt,
    pub public_key: Felt,
    pub authorization: Authorization,
    /// The DEPLOY_ACCOUNT the address commits to (`Plan::new` drops it unless
    /// `Deployment::address` reproduces the address), or
    /// `None` when the wallet does not deploy the account's class: such an account can send once
    /// deployed, but is never deployed from here.
    pub deployment: Option<Deployment>,
}

impl Account {
    pub(crate) fn is_argent(&self) -> bool {
        matches!(self.authorization, Authorization::ArgentSignerArray { .. })
    }

    pub(crate) fn is_braavos(&self) -> bool {
        matches!(self.authorization, Authorization::Braavos { .. })
    }

    pub(crate) fn is_multisig(&self) -> bool {
        matches!(self.authorization, Authorization::ArgentMultisig { .. })
    }

    /// The signature an estimate carries: none for OpenZeppelin and Braavos (validation
    /// skipped), the extension's `argentQueryAccount` shape `(r, s) = (1, 1)` for Ready, and for
    /// a multisig's deployment over its first signer in GUID order.
    pub(crate) fn query_signature(&self) -> Vec<Felt> {
        match &self.authorization {
            Authorization::ArgentMultisig { query_signer, .. } => {
                vec![Felt::ONE, Felt::ZERO, *query_signer, Felt::ONE, Felt::ONE]
            }
            _ if self.is_argent() => self.signature(Felt::ONE, Felt::ONE),
            _ => Vec::new(),
        }
    }

    /// `serializeAccountSignature` for this account's family (a multisig's deployment:
    /// `serializeArgentMultisigDeploySignature`, the same one-signer array).
    pub fn signature(&self, r: Felt, s: Felt) -> Vec<Felt> {
        if self.is_argent() || self.is_multisig() {
            // One signer, `Signer::Starknet` (variant 0), its public key, then `(r, s)`.
            vec![Felt::ONE, Felt::ZERO, self.public_key, r, s]
        } else {
            vec![r, s]
        }
    }
}

/// The ERC-20 a transfer sends, from the wallet's token catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token<'a> {
    pub address: Felt,
    pub symbol: &'a str,
    pub decimals: u8,
}

/// Why a transfer request was refused before any plan exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferRefusal {
    /// Not a felt, or zero (`buildErc20TransferCall`'s "Invalid transfer address").
    InvalidRecipient,
    InvalidAmount(SendAmountError),
}

/// The one ERC-20 call every review, hash and record is derived from. Built only by
/// `Transfer::new`, so the call that is signed is always the one the review describes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transfer {
    pub(crate) symbol: String,
    pub(crate) token_address: Felt,
    pub(crate) is_strk: bool,
    pub(crate) recipient: Felt,
    pub(crate) amount: U256,
    /// The amount as typed (trimmed), for the review and the activity record.
    pub(crate) amount_text: String,
    pub(crate) calldata: Vec<Felt>,
    pub(crate) summary: String,
    pub(crate) flags: Vec<ReviewFlag>,
    pub(crate) fee_balance: Option<U256>,
}

impl Transfer {
    /// Validates and canonicalises a transfer of `amount` (decimal text as typed) of `token` from
    /// `account` to `recipient` (any spelling `calls::validate_recipient` accepts), and derives
    /// its calldata, summary and the verifier's flags. `trusted` is every other address the
    /// person would recognise on the network and `tokens` every token contract the wallet knows,
    /// for `calls::transfer_flags`. `fee_balance` is the STRK the host last read, for the
    /// shortfall warning only.
    pub fn new(
        account: &Account,
        token: Token<'_>,
        recipient: &str,
        amount: &str,
        trusted: &[Felt],
        tokens: &[Felt],
        fee_balance: Option<U256>,
    ) -> Result<Self, TransferRefusal> {
        let recipient = calls::validate_recipient(recipient)
            .filter(|recipient| *recipient != Felt::ZERO)
            .ok_or(TransferRefusal::InvalidRecipient)?;
        let parsed = calls::parse_token_amount(amount, token.decimals)
            .map_err(TransferRefusal::InvalidAmount)?;
        let calldata = calls::transfer_execute_calldata(&token.address, &recipient, &parsed)
            .ok_or(TransferRefusal::InvalidRecipient)?;
        Ok(Self {
            symbol: token.symbol.into(),
            token_address: token.address,
            is_strk: token.symbol == "STRK",
            recipient,
            amount: parsed,
            amount_text: amount.trim().into(),
            calldata,
            summary: calls::transfer_summary(&parsed, token.decimals, token.symbol, &recipient),
            flags: calls::transfer_flags(&recipient, &account.address, trusted, tokens),
            fee_balance,
        })
    }

    /// The verifier's flags, for a wallet that shows them before a plan runs.
    pub fn flags(&self) -> &[ReviewFlag] {
        &self.flags
    }
}

/// What the plan does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Transfer(Box<Transfer>),
    /// A reviewed batch of calls, submitted as a transfer is (`Invoke::reviewed`).
    Invoke(Box<Invoke>),
    /// The standalone Deploy account flow.
    Deployment,
    /// Reads one recorded transaction's status and settles its record; never signs.
    Refresh {
        hash: Felt,
    },
    /// Reads whether the live account accepts this wallet's signature (`requireLiveAuthorizable
    /// Class`): the chain, then the review's account checks; never signs (`plan_authorize`).
    Authorize,
}

/// Why the host would not sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignRefusal {
    /// The session the plan was prepared in has ended.
    Locked,
    Failed,
}

/// What a pending activity record describes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingKind {
    Transfer {
        amount: String,
        recipient: Felt,
        symbol: String,
        token_address: Felt,
    },
    /// A call batch; the record's summary is its review's, or the text its builder named.
    Invoke {
        /// The amount and token the batch's builder named for the row (a swap, a stake).
        asset: Option<ActivityAsset>,
        /// The payee the row names, when the batch's builder named one (an NFT's recipient,
        /// `recordSubmittedActivity`'s `counterparty`).
        counterparty: Option<Felt>,
    },
    Deployment,
}

/// The record a wallet writes before a signed write leaves the core, keyed by its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRecord {
    pub hash: Felt,
    pub kind: PendingKind,
    pub summary: String,
    pub submitted_at: u64,
}
