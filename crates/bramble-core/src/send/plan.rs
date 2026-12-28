//! `TransferPlan`: mobile's FFI object around `wallet_core::send::plan::Plan`, the core-owned
//! state machine for one reviewed transfer (or standalone deployment, or status refresh). The
//! step order is the extension's recorded wire order; `mobile/docs/transactions.md` §3.
//!
//! The wrapper holds what ties a plan to this wallet: the vault record it signs for, the session
//! generation it was prepared in. Its `PlanHost` (`plan_host.rs`) connects session checks,
//! signing, activity observation and explorer links to Bramble.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use wallet_core::activity::detail::submitted_price;
use wallet_core::allowances::retention::Ranking;
use wallet_core::gasless::CheckedQuote;
use wallet_core::history::activity::{RelayExecution, UserFee};
use wallet_core::history::activity_rules::{price_json, relay_json, user_fee_json};
use wallet_core::send::plan::{Kind, PendingKind, PendingRecord, PendingRow, Plan, PlanHost};
use wallet_core::send::plan_gasless::{GaslessBasis, RelayStep};
use wallet_core::send::types::SendError as CoreSendError;
use wallet_core::Felt;

use super::gasless_sign::GaslessRun;
use super::types::{
    ActivityKind, ReviewedCall, RiskFlag, SendCancelOutcome, SendError, SendFailure, SendStep,
    StepReply, TransferReview,
};
use super::wallet_ext::PlanAccount;
use wallet_core::activity::store::{kind_text, Entry};
use wallet_core::history::activity::TransferDirection;
use wallet_core::history::activity_rules::direction_text;

use crate::activity::{file_row, with_log};
use crate::felt;
use crate::networks::NetworkId;
use crate::portfolio::model::DisplayCurrency;
use crate::portfolio::prices::{PriceBook, PricePlan};
use crate::privacy::maturity::{self, MaturityAccess};
use crate::wallet::WalletCore;

/// Bramble's send numbers, until 2.7 moves them to `bramble-core`: the same values as its
/// `FEE_MARGIN_PERCENT`, `REVIEWED_FEE_HEADROOM` and `CONFIRMATION_DELAYS_MS`, each checked
/// against `extension-transactions-rules.json` (`fixture_tests.rs`).
pub(crate) const FEE_MARGIN_PERCENT: u32 = 50;
pub(crate) const REVIEWED_FEE_HEADROOM: wallet_core::send::fees::Headroom =
    wallet_core::send::fees::Headroom {
        numerator: 3,
        denominator: 2,
    };
/// The confirmation checkpoints of the extension's `CONFIRMATION_DELAYS_MS`.
pub const CONFIRMATION_DELAYS_MS: [u32; 12] = [
    0, 250, 500, 900, 1_500, 2_500, 4_000, 5_000, 7_500, 10_000, 10_000, 10_000,
];
pub(crate) const SEND_POLICY: wallet_core::send::plan::Policy = wallet_core::send::plan::Policy {
    fee_margin_percent: FEE_MARGIN_PERCENT,
    reviewed_fee_headroom: REVIEWED_FEE_HEADROOM,
    confirmation_delays_ms: &CONFIRMATION_DELAYS_MS,
    max_invoke_calls: crate::MAX_INVOKE_CALLS,
    max_call_calldata_felts: crate::MAX_CALL_CALLDATA_FELTS,
    gateway_hosts: crate::catalogs::networks::WALLET_GATEWAY_HOSTS,
};

/// One plan. Dropped on any edit, lock or dismissal; a new plan means a new review.
#[derive(uniffi::Object)]
pub struct TransferPlan {
    pub(crate) core: Weak<WalletCore>,
    /// The account's id, `<networkId>:<address>` (the extension's account id). It scopes
    /// activity and a site's grant: the vault record, or a presented multisig (`for_multisig`).
    pub(crate) account_id: String,
    /// The vault record every signature for this plan is requested by: `account_id` itself, or
    /// the member that signs a threshold-1 multisig's invoke.
    pub(crate) signer_id: String,
    pub(crate) network: NetworkId,
    /// The session generation (`lock_epoch`) the plan was prepared in.
    pub(crate) generation: u64,
    plan: Mutex<Plan>,
    /// Where a public send's price at submission comes from (`price_with`).
    prices: Mutex<Option<(Arc<PriceBook>, DisplayCurrency)>>,
    /// What a batch's allowance changes are evicted by (`allowances::ranking`).
    ranking: Ranking,
    maturity: Option<MaturityAccess>,
    /// The site whose grant must still name `account_id` whenever the plan checks its session
    /// and signs (`resolveOriginAccount` before the extension's invoke signs); `None` for the
    /// wallet's own sends.
    pub(crate) dapp_origin: Option<String>,
    /// Where a gasless send taken from this plan stands (`gasless_sign.rs`).
    pub(super) gasless_run: Mutex<GaslessRun>,
    /// Set when a session check found the session current but the site's grant gone, so the
    /// page is answered as the extension answers "origin not connected".
    pub(super) grant_lost: AtomicBool,
}

impl TransferPlan {
    /// A plan for `kind` from `acting`. A batch's allowance changes are filed ranked by
    /// `ranking`: the trusted tokens its review read.
    pub(crate) fn new(
        core: &Arc<WalletCore>,
        acting: PlanAccount,
        kind: Kind,
        ranking: Ranking,
    ) -> Arc<Self> {
        let plan = Plan::new(acting.account.clone(), kind, SEND_POLICY);
        Self::with_plan(core, acting, plan, ranking)
    }

    /// A plan built elsewhere (a multisig deployment), signed for and recorded under `acting`.
    pub(crate) fn with_plan(
        core: &Arc<WalletCore>,
        acting: PlanAccount,
        plan: Plan,
        ranking: Ranking,
    ) -> Arc<Self> {
        let account_id = acting.account_id.clone();
        Self::build(core, acting, plan, ranking, account_id, None)
    }

    /// The one constructor: `signer` signs, `account_id` is what activity and `dapp_origin`'s
    /// grant are scoped to.
    fn build(
        core: &Arc<WalletCore>,
        signer: PlanAccount,
        plan: Plan,
        ranking: Ranking,
        account_id: String,
        dapp_origin: Option<String>,
    ) -> Arc<Self> {
        // A Ledger account signs on its device, never through `sign_for_plan`, whoever built the
        // plan (a multisig deployment's deployer too).
        let plan = match signer.device {
            Some((device, index)) => plan.with_device(device, index),
            None => plan,
        };
        let maturity = plan
            .invoke()
            .filter(|invoke| invoke.proof().is_some())
            .map(|_| MaturityAccess::new(core));
        Arc::new(Self {
            core: Arc::downgrade(core),
            signer_id: signer.account_id,
            account_id,
            network: signer.network,
            generation: signer.generation,
            plan: Mutex::new(plan),
            prices: Mutex::new(None),
            ranking,
            maturity,
            dapp_origin,
            gasless_run: Mutex::new(GaslessRun::Idle),
            grant_lost: AtomicBool::new(false),
        })
    }

    /// A site's invoke from a vault account (`DappSession::approve_invoke`): its grant is checked
    /// again before every signature, as the multisig's is.
    pub(crate) fn for_site(
        core: &Arc<WalletCore>,
        acting: PlanAccount,
        kind: Kind,
        origin: &str,
        ranking: Ranking,
    ) -> Arc<Self> {
        let plan = Plan::new(acting.account.clone(), kind, SEND_POLICY);
        let account_id = acting.account_id.clone();
        Self::build(core, acting, plan, ranking, account_id, Some(origin.into()))
    }

    /// A threshold-1 multisig's dapp invoke (`dapp_multisig_invoke`): signed by `member`, its
    /// device included, and recorded and granted under `multisig_id` for `origin`.
    pub(crate) fn for_multisig(
        core: &Arc<WalletCore>,
        member: PlanAccount,
        plan: Plan,
        multisig_id: String,
        origin: &str,
        ranking: Ranking,
    ) -> Arc<Self> {
        Self::build(
            core,
            member,
            plan,
            ranking,
            multisig_id,
            Some(origin.into()),
        )
    }

    pub(super) fn lock_plan(&self) -> MutexGuard<'_, Plan> {
        // A poisoned lock means a panic mid-step: close the plan rather than continue.
        self.plan.lock().unwrap_or_else(|poisoned| {
            let mut guard = poisoned.into_inner();
            guard.close();
            guard
        })
    }

    /// The reviewed standalone deployment a sponsor may pay for (`Plan::deployment_basis`).
    pub(crate) fn deployment_basis(&self) -> Option<wallet_core::send::plan::DeploymentBasis> {
        self.lock_plan().deployment_basis()
    }

    /// The reviewed send the gasless path may take (`Plan::gasless_basis`).
    pub(crate) fn gasless_basis(&self) -> Option<GaslessBasis> {
        let strk = super::gasless::strk_address(self.network)?;
        self.lock_plan().gasless_basis(&strk)
    }

    /// Hands the reviewed send to the gasless path, closing this plan (`Plan::take_for_gasless`).
    pub(crate) fn take_for_gasless(&self) -> Option<GaslessBasis> {
        let strk = super::gasless::strk_address(self.network)?;
        // Running is set under the plan's lock (order: plan, then run), so no reader sees the
        // plan closed by the take without the gasless send it was taken for (`end_state`).
        let mut plan = self.lock_plan();
        let taken = plan.take_for_gasless(&strk);
        if taken.is_some() {
            self.set_gasless_run(GaslessRun::Running);
        }
        taken
    }

    /// Whether the account signs on a device, its relay too (`Plan::signs_on_device`).
    pub(crate) fn signs_on_device(&self) -> bool {
        self.lock_plan().signs_on_device()
    }

    /// Whether the relay signature is the device's, still to come (`Plan::relaying`).
    pub(crate) fn relay_device_pending(&self) -> bool {
        self.lock_plan().relay_device_pending()
    }

    /// Starts the device's signature over a checked outside execution (`Plan::sign_relay`).
    pub(crate) fn sign_relay(&self, quote: &CheckedQuote<'_>) -> Result<RelayStep, CoreSendError> {
        self.lock_plan().sign_relay(self, quote)
    }

    /// Feeds the device's answer to the relay signature (`Plan::advance_relay`).
    pub(crate) fn advance_relay(&self, reply: StepReply) -> Result<RelayStep, CoreSendError> {
        self.lock_plan().advance_relay(self, reply)
    }

    /// The invoke's hash once the node accepted it (`Plan::accepted_invoke`).
    pub(crate) fn accepted_invoke(&self) -> Option<Felt> {
        self.lock_plan().accepted_invoke()
    }

    /// How many hashes this plan has signed; for tests that prove a refusal reached no signer.
    #[doc(hidden)]
    pub fn signatures_made(&self) -> u32 {
        self.lock_plan().signatures_made()
    }

    /// Closes the plan for internal cleanup, ending a gasless send still running from it.
    pub fn close(&self) {
        let mut plan = self.lock_plan();
        plan.close();
        self.set_gasless_run(GaslessRun::Ended);
    }
}

#[uniffi::export]
impl TransferPlan {
    /// Feeds the last reply and returns the next thing the host must do. A reply whose id is not
    /// the one outstanding, or a reply kind the current step does not expect, returns
    /// `OutOfOrder` and closes the plan (fail closed). A `Failed` step also closes it.
    // An error never means "nothing was sent": `interrupted_failure` says whether a signed write
    // left (the hosts call it on every error; `transactions_lifecycle.rs` pins it).
    pub fn advance(&self, reply: StepReply) -> Result<SendStep, SendError> {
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
        plan.advance(self, reply).map_err(SendError::from)
    }

    /// The review the last `Review` step announced; `None` before the first review.
    pub fn current_review(&self) -> Option<TransferReview> {
        self.lock_plan().current_review().cloned()
    }

    /// What the journey must report if the plan stops (closed by a lock, backgrounding, or
    /// dismissal) after a signed write may have left the device: the invoke as
    /// `SubmissionIndeterminate`, an automatic deployment as `DeploymentUnconfirmed` (the
    /// extension's `Account deployment was broadcast as <hash>, but confirmation is unknown`),
    /// each with its hash. `None` while no write has been handed out, when "not sent" is true.
    pub fn interrupted_failure(&self) -> Option<SendFailure> {
        self.lock_plan().interrupted_failure()
    }

    /// Stops the plan and reports any write already handed out for reconciliation.
    pub fn cancel(&self) -> SendCancelOutcome {
        self.lock_plan().cancel()
    }

    /// Prices the send's activity record as it is written, as the extension's
    /// `withSubmittedPrice`: the unit price `prices` holds for the token in `currency` (the
    /// display currency), read from its cache only and only while fresh. Without this call, or
    /// without a fresh price, the record carries none; a price never holds up a send.
    pub fn price_with(&self, prices: Arc<PriceBook>, currency: DisplayCurrency) {
        *self.prices.lock().unwrap_or_else(PoisonError::into_inner) = Some((prices, currency));
    }

    /// A batch's calls as its review shows them, in the order signed (`verifyCalls`'s `calls`),
    /// each with its flags; empty for a transfer, deployment or refresh.
    pub fn reviewed_calls(&self) -> Vec<ReviewedCall> {
        let plan = self.lock_plan();
        let Some(invoke) = plan.invoke() else {
            return Vec::new();
        };
        invoke
            .signed_calls()
            .iter()
            .zip(invoke.calls())
            .map(|(call, reviewed)| ReviewedCall::new(call, reviewed))
            .collect()
    }

    /// A batch's flags as its card lists them, each once (`Plan::risk_flags`); empty for any
    /// other kind (a transfer's are `TransferReview::flags`).
    pub fn risk_flags(&self) -> Vec<RiskFlag> {
        let plan = self.lock_plan();
        plan.risk_flags().into_iter().map(RiskFlag::from).collect()
    }
}

impl TransferPlan {
    /// Files `record`'s row (`recordSubmittedActivity`): this wallet's, pending, priced as a send
    /// is. `user_fee` is a gasless send's signed fee (`userFee`), whose row takes no receipt fee;
    /// `relay` marks it as filed before its execute was posted (`record.hash` is then the signed
    /// message's). A row already holding the hash is kept as it is.
    pub(crate) fn record_row(
        &self,
        core: &WalletCore,
        record: PendingRecord,
        user_fee: Option<&UserFee>,
        relay: Option<&RelayExecution>,
    ) -> PendingRow {
        let (kind, amount, counterparty, token, token_address, outgoing) = row(record.kind);
        let mut entry = Entry {
            account_id: self.account_id.clone(),
            amount,
            counterparty,
            direction: outgoing.then(|| direction_text(TransferDirection::Out).into()),
            failure_notice: None,
            relay: relay.map(relay_json),
            fee_paid: None,
            fee_payer: None,
            finalized_on_l1: None,
            hash: felt::canonical(&record.hash),
            kind: kind_text(kind).into(),
            network_id: self.network.catalog_id().into(),
            not_found_count: None,
            seen_on_chain: None,
            charged_fee_read: None,
            // The one writer of this marker (`recordSubmittedActivity`, audit #163).
            origin: Some("wallet".into()),
            status: "pending".into(),
            submitted_at: record.submitted_at,
            submitted_price: None,
            summary: record.summary,
            token,
            token_address,
            user_fee: user_fee.map(user_fee_json),
        };
        entry.submitted_price = self.price_at_submission(&entry).map(|p| price_json(&p));
        with_log(&core.data_dir, |log| file_row(log, entry, &record.hash))
    }

    // The cached-only read the extension's `capturePrice` makes, at the record's own time.
    fn price_at_submission(
        &self,
        entry: &Entry,
    ) -> Option<wallet_core::history::activity::SubmittedPrice> {
        let (book, currency) = self
            .prices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()?;
        let address = entry.token_address.clone()?;
        let now_ms = entry.submitted_at as f64;
        match book.plan(self.network, vec![address], currency, now_ms, true) {
            PricePlan::Serve { view } => submitted_price(entry, &view),
            PricePlan::Fetch { .. } => None,
        }
    }
}

/// What a pending record's row names: its kind, amount, counterparty, token symbol, token
/// address, and whether it moves value out. Only a public send does (`transfer-ops.ts`); a
/// batch's row names a token without a direction, as the extension's swap and staking rows do,
/// and a payee only when its builder named one (an NFT send's, `nft-transfer-submit.ts`).
fn row(kind: PendingKind) -> (ActivityKind, Text, Text, Text, Text, bool) {
    match kind {
        PendingKind::Transfer {
            amount,
            recipient,
            symbol,
            token_address,
        } => (
            ActivityKind::Transfer,
            Some(amount),
            Some(felt::canonical(&recipient)),
            Some(symbol),
            Some(felt::canonical(&token_address)),
            true,
        ),
        PendingKind::Invoke {
            asset,
            counterparty,
        } => {
            let counterparty = counterparty.map(|payee| felt::canonical(&payee));
            match asset {
                Some(asset) => (
                    ActivityKind::Invoke,
                    asset.amount,
                    counterparty,
                    Some(asset.symbol),
                    Some(felt::canonical(&asset.token_address)),
                    false,
                ),
                None => (ActivityKind::Invoke, None, counterparty, None, None, false),
            }
        }
        PendingKind::Deployment => (ActivityKind::Deploy, None, None, None, None, false),
    }
}

type Text = Option<String>;

#[path = "plan_host.rs"]
mod plan_host;

#[cfg(test)]
mod tests {
    use super::*;
    use wallet_core::send::plan::ActivityAsset;

    #[test]
    fn a_batchs_row_names_its_token_without_a_direction_and_a_send_moves_value_out() {
        let token = Felt::from(0x51u8);
        let swap = PendingKind::Invoke {
            asset: Some(ActivityAsset {
                amount: Some("0.01".into()),
                symbol: "ETH".into(),
                token_address: token,
            }),
            counterparty: None,
        };
        let address = Some(felt::canonical(&token));
        assert_eq!(
            row(swap),
            (
                ActivityKind::Invoke,
                Some("0.01".into()),
                None,
                Some("ETH".into()),
                address.clone(),
                false
            )
        );
        let send = PendingKind::Transfer {
            amount: "1.5".into(),
            recipient: Felt::from(0x7u8),
            symbol: "STRK".into(),
            token_address: token,
        };
        let (kind, .., sent_token, outgoing) = row(send);
        assert_eq!(
            (kind, sent_token, outgoing),
            (ActivityKind::Transfer, address, true)
        );
        let bare = PendingKind::Invoke {
            asset: None,
            counterparty: None,
        };
        assert_eq!(
            row(bare),
            (ActivityKind::Invoke, None, None, None, None, false)
        );
        let nft = PendingKind::Invoke {
            asset: None,
            counterparty: Some(Felt::from(0x7u8)),
        };
        assert_eq!(
            row(nft),
            (
                ActivityKind::Invoke,
                None,
                Some("0x7".into()),
                None,
                None,
                false
            )
        );
    }
}
