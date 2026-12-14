//! The sponsored deployment's submission (`submitSponsoredAccountDeployment`), branch for branch:
//! reserve the account (or resolve its earlier attempt), persist the attempt before the relay
//! hears anything, read the chain, quote, broadcast the wallet's own frozen deployment, and file
//! the relay's hash as a sponsored deploy row only when no row of any account holds it.

use serde_json::Value;
use wallet_core::activity::store::Entry;
use wallet_core::gasless::sponsored_deploy::{
    judge_execute, judge_quote, ExecuteVerdict, QuoteVerdict, Relay,
};
use wallet_core::gasless::sponsored_pending::{
    AttemptState, AttemptTime, OnChain, PendingAccount, Reserve,
};
use wallet_core::portfolio::wire::{HttpOutcome, HttpRequest};
use wallet_core::send::judge::{self, ClassHashAnswer};
use wallet_core::send::plan::DEPLOY_SUMMARY;
use wallet_core::Felt;

use crate::activity::with_log;
use crate::sponsored_deploy::{
    attempt, class_on_chain, class_read, failed, refusal_window_end, with_pending,
    SponsoredDeployReply as Reply, SponsoredDeployStep as Step, SponsoredDeployment,
    ALREADY_DEPLOYED, CLASS_READ_ID, DEPLOYMENT_IN_PROGRESS, DEPLOYMENT_STATUS_UNKNOWN,
    WALLET_LOCKED,
};
use crate::{felt, WalletCore};

/// Where the offer and its submission stand. `now` is the wall clock `Confirm` passed.
pub(crate) enum Stage {
    Start,
    /// The earlier attempt's class read, for the offer.
    OfferChain,
    OfferQuote,
    /// `Available` was offered; waiting for `Confirm`.
    Offered,
    /// The earlier attempt's class read, at submission.
    ReserveChain {
        now: u64,
    },
    /// Reserved and persisted; the deployment read.
    Status {
        now: u64,
    },
    Quote {
        now: u64,
    },
    /// The broadcast is out: from here the hold stays.
    Execute {
        now: u64,
    },
    /// The relay refused the broadcast; the chain is read again.
    Reread {
        now: u64,
        reason: String,
    },
    Closed,
}

impl Stage {
    /// Reserved, and nothing sent yet that could deploy.
    pub(crate) fn reserved_unsent(&self) -> bool {
        matches!(self, Self::Status { .. } | Self::Quote { .. })
    }
}

/// The account and its frozen deployment, as the offer read them.
pub(crate) struct SubmitContext {
    pub(crate) account: PendingAccount,
    pub(crate) account_id: String,
    pub(crate) class_hash: Felt,
    pub(crate) relay: Option<Relay<'static>>,
    /// `sponsoredDeploymentData`, never rebuilt between the quote and the broadcast.
    pub(crate) data: Value,
    /// The wall clock the offer was asked at.
    pub(crate) now_unix_ms: u64,
}

impl SubmitContext {
    pub(crate) fn time(&self, core: &WalletCore) -> AttemptTime {
        self.time_at(core, self.now_unix_ms)
    }

    fn time_at(&self, core: &WalletCore, unix_ms: u64) -> AttemptTime {
        AttemptTime {
            unix_ms,
            clock: core.now(),
        }
    }

    pub(crate) fn quote_request(&self) -> Option<HttpRequest> {
        Some(self.relay.as_ref()?.quote_request(&self.data))
    }

    pub(crate) fn quoted(&self, outcome: &HttpOutcome) -> bool {
        self.relay
            .as_ref()
            .is_some_and(|relay| judge_quote(relay, outcome, &self.data) == QuoteVerdict::Sponsored)
    }
}

/// A reservation's outcome.
enum Reserved {
    Persisted,
    Declined,
    /// An earlier attempt; whether resolving it needs the chain.
    Exists {
        needs_chain: bool,
    },
}

impl SponsoredDeployment {
    pub(crate) fn submit_step(
        &self,
        core: &WalletCore,
        stage: Stage,
        reply: Reply,
    ) -> (Stage, Step) {
        match (stage, reply) {
            (Stage::Offered, Reply::Confirm { now_unix_ms }) => self.confirm(core, now_unix_ms),
            (Stage::ReserveChain { now }, Reply::Rpc { id, body }) if id == CLASS_READ_ID => {
                let on_chain = class_on_chain(&body, &self.context.class_hash);
                self.resolve(core, now, on_chain)
            }
            (Stage::Status { now }, Reply::Rpc { id, body }) if id == CLASS_READ_ID => {
                match judge::class_hash(judge::answer(&body, CLASS_READ_ID)) {
                    ClassHashAnswer::Undeployed => self.quote(now),
                    ClassHashAnswer::Deployed => self.end(core, failed(ALREADY_DEPLOYED)),
                    _ => self.end(core, failed(DEPLOYMENT_STATUS_UNKNOWN)),
                }
            }
            (Stage::Quote { now }, Reply::Http { outcome }) => self.quoted(core, now, &outcome),
            (Stage::Execute { now }, Reply::Http { outcome }) => {
                self.broadcast(core, now, &outcome)
            }
            (Stage::Reread { now, reason }, Reply::Rpc { id, body }) if id == CLASS_READ_ID => {
                match judge::class_hash(judge::answer(&body, CLASS_READ_ID)) {
                    ClassHashAnswer::Deployed => self.end(core, failed(ALREADY_DEPLOYED)),
                    _ => (Stage::Closed, self.declined(core, now, &reason)),
                }
            }
            (stage, _) => {
                self.abandon(core, stage);
                (Stage::Closed, failed("unexpected reply"))
            }
        }
    }

    /// Ends `stage` without its reply (`cancel`, or a reply it did not ask for). A reservation
    /// nothing was sent for is forgotten; a refused broadcast sent nothing either, so it is
    /// declined as the extension declines it when the chain cannot say (`refusedBroadcast`).
    /// Once the broadcast is out, the hold stays.
    pub(crate) fn abandon(&self, core: &WalletCore, stage: Stage) {
        match stage {
            Stage::Reread { now, reason } => {
                self.declined(core, now, &reason);
            }
            stage if stage.reserved_unsent() => self.forget(core),
            _ => {}
        }
    }

    /// `reserve`, then `persist`: a double press finds the first press's entry.
    fn confirm(&self, core: &WalletCore, now: u64) -> (Stage, Step) {
        if !self.session_current(core) {
            return (Stage::Closed, failed(WALLET_LOCKED));
        }
        match self.reserve(core, now) {
            Reserved::Persisted => self.status(now),
            Reserved::Declined => (Stage::Closed, Step::Declined),
            Reserved::Exists { needs_chain: true } => {
                let body = class_read(&self.context.account.address);
                let step = Step::Rpc {
                    id: CLASS_READ_ID,
                    body,
                };
                (Stage::ReserveChain { now }, step)
            }
            Reserved::Exists { needs_chain: false } => self.resolve(core, now, OnChain::Unknown),
        }
    }

    fn reserve(&self, core: &WalletCore, now: u64) -> Reserved {
        let time = self.context.time_at(core, now);
        let account = &self.context.account;
        with_pending(&core.data_dir, |store, storage| {
            match store.reserve(account, &time) {
                // An attempt that cannot be stored is not made.
                Reserve::Reserved if store.save(storage) => Reserved::Persisted,
                Reserve::Reserved | Reserve::Full => Reserved::Declined,
                Reserve::Exists => Reserved::Exists {
                    needs_chain: store.needs_chain(account),
                },
            }
        })
    }

    /// An earlier attempt: deployed, held, or over and reserved afresh.
    fn resolve(&self, core: &WalletCore, now: u64, on_chain: OnChain) -> (Stage, Step) {
        let time = self.context.time_at(core, now);
        match attempt(&core.data_dir, &self.context.account, &time, on_chain).0 {
            AttemptState::Deployed => (Stage::Closed, failed(ALREADY_DEPLOYED)),
            AttemptState::Held => (Stage::Closed, failed(DEPLOYMENT_IN_PROGRESS)),
            AttemptState::None => match self.reserve(core, now) {
                Reserved::Persisted => self.status(now),
                _ => (Stage::Closed, Step::Declined),
            },
            AttemptState::MayLand | AttemptState::Refused => (Stage::Closed, Step::Declined),
        }
    }

    fn status(&self, now: u64) -> (Stage, Step) {
        let body = class_read(&self.context.account.address);
        let step = Step::Rpc {
            id: CLASS_READ_ID,
            body,
        };
        (Stage::Status { now }, step)
    }

    fn quote(&self, now: u64) -> (Stage, Step) {
        match self.context.quote_request() {
            Some(request) => (Stage::Quote { now }, Step::Http { request }),
            None => (Stage::Closed, Step::Declined),
        }
    }

    /// A quote never broadcasts: only the sponsor's own refusal is remembered (`declined`). The
    /// session is checked again just before the broadcast is handed out (plan D7).
    fn quoted(&self, core: &WalletCore, now: u64, outcome: &HttpOutcome) -> (Stage, Step) {
        let Some(relay) = self.context.relay.as_ref() else {
            return self.end(core, Step::Declined);
        };
        match judge_quote(relay, outcome, &self.context.data) {
            QuoteVerdict::Sponsored if self.session_current(core) => {
                let request = relay.execute_request(&self.context.data);
                (Stage::Execute { now }, Step::Http { request })
            }
            QuoteVerdict::Sponsored => self.end(core, failed(WALLET_LOCKED)),
            QuoteVerdict::Refused(reason) => (Stage::Closed, self.declined(core, now, &reason)),
            QuoteVerdict::Unavailable => self.end(core, Step::Declined),
        }
    }

    fn broadcast(&self, core: &WalletCore, now: u64, outcome: &HttpOutcome) -> (Stage, Step) {
        let Some(relay) = self.context.relay.as_ref() else {
            return (Stage::Closed, unknown(None));
        };
        match judge_execute(relay, outcome) {
            ExecuteVerdict::Hash(hash) => (Stage::Closed, self.record(core, now, &hash)),
            ExecuteVerdict::Indeterminate => (Stage::Closed, unknown(None)),
            ExecuteVerdict::Refused(reason) => {
                let body = class_read(&self.context.account.address);
                let step = Step::Rpc {
                    id: CLASS_READ_ID,
                    body,
                };
                (Stage::Reread { now, reason }, step)
            }
        }
    }

    /// `recordDeploy`: the row is written only if no row of any account carries the hash; then
    /// the hash joins the attempt. Otherwise the hold stays and the chain decides; the reply
    /// names the hash only when the log could not say.
    fn record(&self, core: &WalletCore, now: u64, hash: &Felt) -> Step {
        let hash_text = felt::canonical(hash);
        let entry = deploy_row(&self.context, &hash_text, now);
        match with_log(&core.data_dir, |log| log.record_if_absent(entry)) {
            Some(true) => {
                with_pending(&core.data_dir, |store, storage| {
                    store.record_hash(&self.context.account, *hash);
                    store.save(storage)
                });
                Step::Submitted {
                    transaction_hash: hash_text,
                }
            }
            Some(false) => unknown(None),
            None => unknown(Some(hash_text)),
        }
    }

    /// The sponsor said no and nothing was sent: a refusal with a known window is recorded,
    /// any other forgotten, and one that cannot be written falls back to forgetting.
    fn declined(&self, core: &WalletCore, now: u64, reason: &str) -> Step {
        let account = &self.context.account;
        with_pending(&core.data_dir, |store, storage| {
            match refusal_window_end(reason, now) {
                Some(until) => store.record_refusal(account, now, until),
                None => store.forget(account),
            }
            if !store.save(storage) {
                store.forget(account);
                store.save(storage);
            }
        });
        Step::Declined
    }

    /// Forgets the attempt (nothing was sent) and ends with `step`.
    fn end(&self, core: &WalletCore, step: Step) -> (Stage, Step) {
        self.forget(core);
        (Stage::Closed, step)
    }

    pub(crate) fn forget(&self, core: &WalletCore) {
        with_pending(&core.data_dir, |store, storage| {
            store.forget(&self.context.account);
            store.save(storage)
        });
    }
}

fn unknown(transaction_hash: Option<String>) -> Step {
    Step::OutcomeUnknown { transaction_hash }
}

/// The extension's sponsored deploy row: the sponsor paid, so no fee is the person's.
fn deploy_row(context: &SubmitContext, hash: &str, now: u64) -> Entry {
    Entry {
        account_id: context.account_id.clone(),
        amount: None,
        counterparty: None,
        direction: None,
        failure_notice: None,
        fee_payer: Some("sponsor".into()),
        user_fee: None,
        relay: None,
        fee_paid: None,
        origin: Some("wallet".into()),
        submitted_price: None,
        finalized_on_l1: None,
        hash: hash.into(),
        kind: "deploy".into(),
        network_id: context.account.network.catalog_id().into(),
        not_found_count: None,
        seen_on_chain: None,
        charged_fee_read: None,
        status: "pending".into(),
        submitted_at: now,
        summary: DEPLOY_SUMMARY.into(),
        token: None,
        token_address: None,
    }
}
