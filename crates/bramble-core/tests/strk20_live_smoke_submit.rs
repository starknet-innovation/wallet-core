//! Stage B of the live STRK20 smoke (`strk20_live_smoke`): Stage A's proof submitted through the
//! route the wallet will use. The batch is the extension's (`official-sdk-service.ts`
//! `publicBatch`, `approveCalls`): an `approve` of the pool for its fee and each deposit, summed
//! per token, then the job's `apply_actions`; reviewed by `Invoke::reviewed`, made proof-bearing
//! by `Invoke::with_proof`, and run by `send::plan::Plan` under Bramble's `SEND_POLICY`. The plan
//! builds every body and signs; this file only moves bytes, sleeps when told, and prints.
//!
//! Without `STRK20_SMOKE_SUBMIT` it stops at the plan's review and says nothing was submitted.
//! With it, the reviewed network fee must be within `STRK20_SMOKE_MAX_FEE` before `Confirm`, the
//! first point anything is signed.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use std::cell::{Cell, RefCell};
use std::sync::Arc;
use std::time::Instant;

use bramble_core::catalogs::accounts::send_authorization;
use bramble_core::catalogs::networks;
use starknet_wallet_core::allowances::calls::AllowanceChange;
use starknet_wallet_core::history::explorer::explorer_transaction_url;
use starknet_wallet_core::host::Clock;
use starknet_wallet_core::privacy::proof::{CallAndProof, ReviewedAction};
use starknet_wallet_core::privacy::{self, FeeAnswer};
use starknet_wallet_core::send::call_decode::Known;
use starknet_wallet_core::send::calls::{erc20_approve, Call};
use starknet_wallet_core::send::fees::FeeUnit;
use starknet_wallet_core::send::judge::{Observation, TxStatus};
use starknet_wallet_core::send::maturity::{
    LiveSends, MaturityHost, MaturityRecord, MaturityScope,
};
use starknet_wallet_core::send::maturity_store::MaturityStore;
use starknet_wallet_core::send::plan::{
    Account, Invoke, Kind, PendingRecord, PendingRow, Plan, PlanHost, SignRefusal,
};
use starknet_wallet_core::send::proof_invoke::{Maturity, ProofSubmission};
use starknet_wallet_core::send::review_flags::ReviewContext;
use starknet_wallet_core::send::types::{SendError, SendStep, StepReply};
use starknet_wallet_core::send::u256::U256;
use starknet_wallet_core::{felt, sign_stark_hash, Felt, NetworkId, SecretFelt, StarkSignature};

use crate::plan_support::MemoryStorage;
use crate::strk20_live_smoke::{now_ms, rpc_read, Report, Transport};
use crate::strk20_live_smoke_config::{Config, MAX_FEE, SUBMIT};

/// Bramble's maturity numbers, the extension's (`official-sdk-maturity.ts`).
pub const EXTENSION_MATURITY: Maturity = bramble_core::strk20::STRK20_MATURITY;

/// Bramble's `limits.maxPoolFee` (`generated/privacy.json`): no bound.
const MAX_POOL_FEE: u128 = u128::MAX;

/// The dev wallet as the plan's host: the account key (never printed), an in-memory session and
/// activity log, and Bramble's explorer.
struct DevWallet<'a> {
    key: &'a SecretFelt,
    network: NetworkId,
    signed: Cell<u32>,
    pending: RefCell<Vec<PendingRecord>>,
    storage: MemoryStorage,
    live: Arc<LiveSends>,
    clock: Monotonic,
}

/// The process's monotonic clock.
struct Monotonic(Instant);

impl Clock for Monotonic {
    fn monotonic_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
    fn boot_id(&self) -> String {
        "smoke".into()
    }
}

impl PlanHost for DevWallet<'_> {
    fn session_current(&self) -> bool {
        true
    }
    fn sign(&self, hash: &Felt, _renew: bool) -> Result<StarkSignature, SignRefusal> {
        self.signed.set(self.signed.get() + 1);
        sign_stark_hash(self.key, &felt::canonical(hash)).map_err(|_| SignRefusal::Failed)
    }
    fn record_pending(&self, record: PendingRecord) -> PendingRow {
        self.pending.borrow_mut().push(record);
        PendingRow::Created
    }
    fn record_allowances(&self, _hash: &Felt, _changes: &[AllowanceChange]) {}
    fn observe(&self, _hash: &Felt, _observation: Observation) -> Option<TxStatus> {
        None
    }
    fn explorer_url(&self, hash: &str) -> Option<String> {
        explorer_transaction_url(networks::all(), self.network, hash.to_owned())
    }
    fn maturity(&self) -> Option<MaturityHost<'_>> {
        Some(MaturityHost {
            storage: &self.storage,
            live: &self.live,
            clock: &self.clock,
        })
    }
}

/// `approveCalls(actions, pool, poolFee)`: the pool fee in STRK, then each deposit, summed per
/// token in first-seen order.
fn approvals(
    actions: &[ReviewedAction],
    strk: Felt,
    pool: Felt,
    pool_fee: u128,
) -> Option<Vec<Call>> {
    let mut sums: Vec<(Felt, U256)> = Vec::new();
    if pool_fee > 0 {
        sums.push((strk, U256::from_u128(pool_fee)));
    }
    for action in actions {
        let ReviewedAction::Deposit { token, amount, .. } = action else {
            continue;
        };
        let digits = felt::canonical(amount);
        let amount = U256::from_hex(digits.trim_start_matches("0x"))?;
        match sums.iter_mut().find(|(t, _)| t == token) {
            Some((_, sum)) => *sum = sum.checked_add(amount)?,
            None => sums.push((*token, amount)),
        }
    }
    Some(
        sums.into_iter()
            .map(|(token, amount)| erc20_approve(token, pool, amount))
            .collect(),
    )
}

/// Runs the plan from `reply` until it needs more than the node or a pause.
fn drive(
    plan: &mut Plan,
    host: &DevWallet<'_>,
    config: &Config,
    transport: &mut dyn Transport,
    report: &mut Report,
    mut reply: StepReply,
) -> Result<SendStep, SendError> {
    loop {
        let step = plan.advance(host, reply)?;
        reply = match &step {
            SendStep::Rpc {
                id,
                body,
                purpose,
                is_write,
            } => {
                let what = format!("{purpose:?}{}", if *is_write { " (write)" } else { "" });
                match rpc_read(config, transport, report, &what, body) {
                    Some(body) => StepReply::Rpc {
                        id: *id,
                        body,
                        now_ms: now_ms(),
                        status: None,
                        url: None,
                    },
                    None => StepReply::TransportFailure {
                        id: *id,
                        now_ms: now_ms(),
                    },
                }
            }
            SendStep::Wait { delay_ms } => {
                report.note(format!("waiting {delay_ms} ms"));
                transport.sleep(u64::from(*delay_ms));
                StepReply::WaitElapsed
            }
            _ => return Ok(step),
        };
    }
}

/// Stage B over Stage A's proof: the hash of the accepted write, or `None` with the reason
/// printed. Nothing is signed before the review and the fee cap have passed.
pub fn stage_b(
    config: &Config,
    transport: &mut dyn Transport,
    report: &mut Report,
    proof: &CallAndProof,
) -> Option<String> {
    let pool = config.route.pool;
    let info = networks::info(config.network);
    let strk = info
        .tokens
        .iter()
        .find(|token| token.symbol == "STRK")
        .and_then(|token| felt::parse(&token.address));
    let fee_body = privacy::pool_fee_request(0, &config.route.pool_address);
    let pool_fee = rpc_read(config, transport, report, "pool fee", &fee_body)
        .map(|body| privacy::judge_pool_fee(&body, 0, MAX_POOL_FEE));
    let (Some(strk), Some(FeeAnswer::Fee(pool_fee))) = (strk, pool_fee) else {
        report.note("stage B: the pool fee is unreadable; nothing submitted".into());
        return None;
    };
    let Some(mut calls) = approvals(&config.actions, strk, pool, pool_fee) else {
        report.note("stage B: an approval does not fit a u256; nothing submitted".into());
        return None;
    };
    calls.push(proof.call.clone());

    let account = Account {
        network: config.network,
        address: config.account,
        public_key: config.public_key,
        authorization: send_authorization(config.family),
        // A proof-bearing plan never deploys.
        deployment: None,
    };
    let context = ReviewContext {
        known: Known {
            tokens: &info.tokens,
            nft_contracts: &[],
        },
        ..ReviewContext::default()
    };
    let submission = ProofSubmission {
        proof: proof.proof.clone(),
        maturity: EXTENSION_MATURITY,
    };
    let policy = bramble_core::SEND_POLICY;
    let invoke = match Invoke::reviewed(&account, calls, &policy, &context) {
        Ok(invoke) => invoke
            .with_proof(&pool, submission)
            .map_err(|e| e.to_string()),
        Err(refusal) => Err(refusal.to_string()),
    };
    let invoke = match invoke {
        Ok(invoke) => invoke,
        Err(reason) => {
            report.note(format!("stage B: refused: {reason}; nothing submitted"));
            return None;
        }
    };
    report.note(format!("stage B: pool fee {pool_fee} FRI"));
    for call in invoke.calls() {
        report.note(format!("call: {}", call.summary));
    }
    let host = DevWallet {
        key: &config.key,
        network: config.network,
        signed: Cell::new(0),
        pending: RefCell::default(),
        storage: MemoryStorage::default(),
        live: Arc::default(),
        clock: Monotonic(Instant::now()),
    };
    // The account's last privacy write, if it made one, as the floor the store would hold.
    if let Some(block) = config.prior_block {
        let floor = MaturityRecord::Released {
            accepted_block: block,
        };
        let scope = MaturityScope::of(config.network, &config.account, pool);
        let seeded =
            scope.map(|scope| MaturityStore::new(&host.storage).write(&scope, Some(&floor)));
        if !matches!(seeded, Some(Ok(()))) {
            report.note("stage B: prior block not recorded; nothing submitted".to_string());
            return None;
        }
    }
    let mut plan = Plan::new(account, Kind::Invoke(Box::new(invoke)), policy);
    let reviewed = drive(
        &mut plan,
        &host,
        config,
        transport,
        report,
        StepReply::Start,
    );
    let review = match (reviewed, plan.current_review()) {
        (Ok(SendStep::Review), Some(review)) => review.clone(),
        (step, _) => {
            report.note(format!("stage B: no review: {step:?}; nothing submitted"));
            return None;
        }
    };
    let fee = review.fee.as_ref().filter(|fee| fee.unit == FeeUnit::Fri);
    let max_spend = fee.and_then(|fee| fee.max_spend.parse::<u128>().ok());
    report.note(format!(
        "review: {}; network fee {} (max {} FRI); can confirm: {}",
        review.summary,
        fee.map_or("unavailable", |fee| fee.display.as_str()),
        max_spend.map_or("-".into(), |spend| spend.to_string()),
        review.can_confirm
    ));
    let Some(max_fee) = config.submit_max_fee else {
        report.note(format!(
            "review only: nothing signed or submitted ({SUBMIT} not set)"
        ));
        return None;
    };
    match max_spend {
        Some(spend) if review.can_confirm && spend <= max_fee => {}
        _ => {
            report.note(format!(
                "stage B: refused: the reviewed fee is unavailable or above {MAX_FEE} \
                 ({max_fee} FRI); nothing signed or submitted"
            ));
            return None;
        }
    }

    let sent = drive(
        &mut plan,
        &host,
        config,
        transport,
        report,
        StepReply::Confirm,
    );
    let hash = match sent {
        Ok(SendStep::Broadcast { hash }) => hash,
        other => {
            report.note(format!(
                "stage B: not broadcast: {other:?}; hashes signed: {}",
                host.signed.get()
            ));
            return None;
        }
    };
    report.note(format!("transaction {hash} accepted by the node"));
    match drive(
        &mut plan,
        &host,
        config,
        transport,
        report,
        StepReply::Proceed,
    ) {
        Ok(SendStep::Finished {
            status,
            explorer_url,
            ..
        }) => report.note(format!(
            "status {status:?}; {}",
            explorer_url.unwrap_or_else(|| "no explorer link".into())
        )),
        other => report.note(format!("status unknown: {other:?}")),
    }
    Some(hash)
}
