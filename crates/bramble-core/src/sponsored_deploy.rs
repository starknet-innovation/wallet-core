//! Sponsored account deployment (audit A17): the Starknet Foundation pays a new account's
//! deploy fee. Bramble's choices (the gateway, the sponsored classes, the store's limits, the
//! texts) and the offer, over `wallet_core::gasless::{sponsored_deploy, sponsored_pending}`; the
//! submission is `sponsored_deploy_submit.rs`.
//!
//! The offer reads a reviewed standalone deployment (`TransferPlan::deployment_basis`): its
//! undeployed verdict and deploy fee are the review's, never read again (plan D5). The host
//! passes the STRK balance and its wall clock; the hold itself is on the core's monotonic clock
//! and its boot (plan D2). Nothing is signed, so a Ledger account is eligible too (plan D8).

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use serde_json::Value;
use wallet_core::gasless::sponsored_deploy::{
    deployment_data, sponsorable, ConstructorShape, Relay, SponsoredClass,
};
use wallet_core::gasless::sponsored_pending::{
    AttemptState, AttemptTime, OnChain, PendingAccount, PendingDeployments, PendingPolicy,
};
use wallet_core::gasless::strk_affordability;
use wallet_core::send::judge::{self, Answer, CallAnswer, ClassHashAnswer};
use wallet_core::send::rpc_bodies;
use wallet_core::send::types::FeeAffordability;
use wallet_core::send::u256::U256;
use wallet_core::Felt;

use crate::activity::with_log;
use crate::catalogs::accounts::catalog;
use crate::files::Directory;
use crate::networks::NetworkId;
use crate::send::plan::TransferPlan;
use crate::wallet_accounts::signing_record;
use crate::WalletCore;

pub(crate) use crate::sponsored_deploy_submit::{Stage, SubmitContext};

/// `SPONSORED_DEPLOY_URLS` (`packages/features/privacy/src/paymaster/sponsored-deploy.ts:109-112`):
/// the wallet gateway's sponsored-deploy routes, both on.
const URLS: [(NetworkId, &str); 2] = [
    (
        NetworkId::Mainnet,
        "https://wallet.nodes.starknet.org/api/sponsored-deploy/mainnet",
    ),
    (
        NetworkId::Sepolia,
        "https://wallet.nodes.starknet.org/api/sponsored-deploy/sepolia",
    ),
];
/// The gateway's deadline and reply bound, as the shield's.
const DEADLINE_MS: u64 = 20_000;
const MAX_BODY_BYTES: u64 = 1024 * 1024;
/// The attempt store: `PENDING_DEPLOYMENTS_LIMIT`, the three-minute hold.
pub(crate) const PENDING_FILE: &str = "pending-deployments.json";
pub(crate) const PENDING_POLICY: PendingPolicy = PendingPolicy {
    file: PENDING_FILE,
    limit: 256,
    hold_ms: 180_000,
};
/// Who pays, as the Deploy screen names them ("Network fee: paid by the {sponsor}").
pub const SPONSOR: &str = "Starknet Foundation";
/// `DEPLOYMENT_IN_PROGRESS`, `DEPLOYMENT_STATUS_UNKNOWN`, and the extension's other texts.
pub(crate) const DEPLOYMENT_IN_PROGRESS: &str =
    "Deploying your account. This can take a few minutes.";
pub(crate) const DEPLOYMENT_STATUS_UNKNOWN: &str =
    "Couldn't confirm whether this account is deployed. Check your connection and try again.";
pub(crate) const ALREADY_DEPLOYED: &str = "account already deployed";
pub(crate) const WALLET_LOCKED: &str = "wallet locked";
const DAY_MS: u64 = 86_400_000;
const HOUR_MS: u64 = 3_600_000;
/// The class reads' JSON-RPC ids.
pub(crate) const CLASS_READ_ID: u64 = 1 << 35;

/// `refusalWindowEnd`: when a sponsor's refusal stops holding back offers. A spent budget waits
/// for the next 00:00 UTC, an attempt this hour for an hour; any other reason is not remembered.
pub fn refusal_window_end(reason: &str, now_unix_ms: u64) -> Option<u64> {
    match reason {
        "sponsorship_budget_exhausted" => Some((now_unix_ms / DAY_MS + 1) * DAY_MS),
        "sponsored_deploy_already_attempted" => now_unix_ms.checked_add(HOUR_MS),
        _ => None,
    }
}

/// The gateway for `network`.
pub(crate) fn relay(network: NetworkId) -> Option<Relay<'static>> {
    let (_, url) = URLS.iter().find(|(on, _)| *on == network)?;
    Some(Relay {
        url,
        rpc_id: crate::privacy::sponsored_shield::SPONSOR_RPC_ID,
        deadline_ms: DEADLINE_MS,
        max_body_bytes: MAX_BODY_BYTES,
    })
}

/// `SPONSORED_DEPLOY_CLASSES`: Bramble's OpenZeppelin class and Argent 0.4.0 (its build and
/// Xverse's). Never Braavos, a multisig or an older class.
pub(crate) fn sponsored_classes() -> [SponsoredClass; 3] {
    let catalog = catalog();
    let class = |class_hash, shape| SponsoredClass { class_hash, shape };
    [
        class(catalog.open_zeppelin_class, ConstructorShape::OpenZeppelin),
        class(catalog.argent_default, ConstructorShape::Argent),
        class(catalog.argent_xverse, ConstructorShape::Argent),
    ]
}

/// Serialises every read-modify-write of the store within the process.
static STORE_LOCK: Mutex<()> = Mutex::new(());

/// Runs `f` over the store in `dir` under the process-wide lock.
pub(crate) fn with_pending<T>(
    dir: &Path,
    f: impl FnOnce(&mut PendingDeployments, &Directory<'_>) -> T,
) -> T {
    let _guard = STORE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let storage = Directory(dir);
    f(
        &mut PendingDeployments::load(&storage, PENDING_POLICY),
        &storage,
    )
}

/// `sponsoredAttemptState` under the store's lock, saving what it changed. `failed` reads
/// Activity in every scope.
pub(crate) fn attempt(
    dir: &Path,
    account: &PendingAccount,
    time: &AttemptTime,
    on_chain: OnChain,
) -> (AttemptState, bool) {
    with_pending(dir, |store, storage| {
        let failed = |hash: &Felt| with_log(dir, |log| log.failed_anywhere(hash));
        let before = store.entries().to_vec();
        let state = store.attempt_state(account, time, on_chain, failed);
        // Written only when the attempt changed it, as the extension's store.
        if store.entries() != before.as_slice() {
            store.save(storage);
        }
        (state, store.readable())
    })
}

/// `guardDeployments` for a plan whose own read found the account undeployed: whether an earlier
/// sponsored attempt holds it. Only the hold is asked, which is the monotonic clock's, so no
/// wall time is needed: a refusal record never holds.
pub(crate) fn held(core: &WalletCore, account: &PendingAccount) -> bool {
    let time = AttemptTime {
        unix_ms: 0,
        clock: core.now(),
    };
    let inside = with_pending(&core.data_dir, |store, _| {
        store.entry(account).is_some_and(|entry| entry.held(&time))
    });
    inside && attempt(&core.data_dir, account, &time, OnChain::Undeployed).0 == AttemptState::Held
}

/// What the chain shows at the address: the account's own class is `Deployed`; another class or
/// a failed read is no verdict (`verifyAccountClassHash`).
pub(crate) fn class_on_chain(body: &str, class_hash: &Felt) -> OnChain {
    let answer = judge::answer(body, CLASS_READ_ID);
    if let Some(Answer::Result(value)) = &answer {
        let wrapped = Some(Answer::Result(Value::Array(vec![value.clone()])));
        return match judge::single_felt(wrapped) {
            CallAnswer::Value(Some(class)) if class == *class_hash => OnChain::Deployed,
            _ => OnChain::Unknown,
        };
    }
    match judge::class_hash(answer) {
        ClassHashAnswer::Undeployed => OnChain::Undeployed,
        _ => OnChain::Unknown,
    }
}

/// The class read's body for `address`.
pub(crate) fn class_read(address: &Felt) -> String {
    rpc_bodies::class_hash_at(CLASS_READ_ID, address)
}

/// What the Deploy screen may offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DeploySponsorship {
    /// The sponsor quoted this exact deployment.
    Available,
    /// An earlier attempt may still land: neither deploy route may run.
    Held,
    None,
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum SponsoredDeployReply {
    Start,
    /// The reply to an `Rpc` step, sent to the account's network.
    Rpc {
        id: u64,
        body: String,
    },
    Http {
        outcome: crate::HttpOutcome,
    },
    /// The person chose the sponsored deploy; `now_unix_ms` is the host's wall clock.
    Confirm {
        now_unix_ms: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SponsoredDeployStep {
    Rpc {
        id: u64,
        body: String,
    },
    /// Send once, with no redirects, retries, caching or credentials.
    Http {
        request: crate::HttpRequest,
    },
    Offer {
        sponsorship: DeploySponsorship,
        sponsor: String,
    },
    Submitted {
        transaction_hash: String,
    },
    /// The sponsor is not paying; nothing was sent. The person deploys self-paid.
    Declined,
    Failed {
        message: String,
    },
    /// The relay may have broadcast; the hold stays and the chain decides.
    OutcomeUnknown {
        transaction_hash: Option<String>,
    },
}

/// One offer, and the submission it may lead to.
#[derive(uniffi::Object)]
pub struct SponsoredDeployment {
    pub(crate) core: Weak<WalletCore>,
    pub(crate) generation: u64,
    pub(crate) context: SubmitContext,
    /// Sponsorable, on a gateway, the review's fee in FRI and the STRK balance short of it.
    eligible: bool,
    pub(crate) state: Mutex<Stage>,
}

#[uniffi::export]
impl WalletCore {
    /// `deploySponsorship` for a reviewed Deploy plan, Deploy screen only (plan D4). `strk_balance`
    /// is the host's last STRK read (base units; `None` unread); `now_unix_ms` its wall clock.
    /// Drive it with `Start`: an `Offer` ends it unless it is `Available`, which waits for
    /// `Confirm`.
    pub fn deploy_sponsorship(
        self: Arc<Self>,
        plan: Arc<TransferPlan>,
        strk_balance: Option<String>,
        now_unix_ms: u64,
    ) -> Arc<SponsoredDeployment> {
        let basis = plan.deployment_basis();
        let address = crate::felt::parse(plan.account_id.split_once(':').map_or("", |(_, a)| a));
        let account = PendingAccount {
            network: plan.network,
            address: address.unwrap_or(Felt::ZERO),
        };
        // The record's class, which the attempt's chain read compares with what is deployed.
        let class_hash = self
            .with_session(false, |session| {
                let record = signing_record(&session.payload, &plan.account_id)
                    .map_err(|_| crate::CoreError::NoWallet)?;
                Ok(record.class_felt())
            })
            .ok();
        let relay = relay(plan.network);
        let data = basis.as_ref().and_then(|basis| {
            sponsorable(&sponsored_classes(), &basis.deployment)
                .then(|| deployment_data(&basis.address, &basis.deployment))
                .flatten()
        });
        let short = basis.as_ref().is_some_and(|basis| {
            let strk = crate::send::gasless::strk_address(plan.network);
            let balance = strk_balance.as_deref().and_then(U256::from_decimal);
            strk.is_some_and(|strk| {
                let fee = Some((basis.fee.spend, basis.fee.unit));
                strk_affordability(&[], &strk, balance, fee) == FeeAffordability::Insufficient
            })
        });
        let eligible = short && relay.is_some() && data.is_some();
        Arc::new(SponsoredDeployment {
            core: Arc::downgrade(&self),
            generation: plan.generation,
            context: SubmitContext {
                account,
                account_id: plan.account_id.clone(),
                class_hash: class_hash.unwrap_or(Felt::ZERO),
                relay,
                data: data.unwrap_or(Value::Null),
                now_unix_ms,
            },
            eligible,
            state: Mutex::new(Stage::Start),
        })
    }
}

#[uniffi::export]
impl SponsoredDeployment {
    /// The next step for `reply`. A reply the current step did not ask for fails and ends it.
    pub fn advance(&self, reply: SponsoredDeployReply) -> SponsoredDeployStep {
        let mut stage = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let current = std::mem::replace(&mut *stage, Stage::Closed);
        let (next, step) = match self.core.upgrade() {
            Some(core) => self.step(&core, current, reply),
            None => (Stage::Closed, failed(WALLET_LOCKED)),
        };
        *stage = next;
        step
    }

    /// Ends the offer. An attempt that sent nothing is forgotten (or, for a refused broadcast,
    /// declined); once the broadcast is out, the hold stays.
    pub fn cancel(&self) {
        let mut stage = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let current = std::mem::replace(&mut *stage, Stage::Closed);
        if let Some(core) = self.core.upgrade() {
            self.abandon(&core, current);
        }
    }
}

impl SponsoredDeployment {
    pub(crate) fn session_current(&self, core: &WalletCore) -> bool {
        core.session_generation() == Some(self.generation)
    }

    fn step(
        &self,
        core: &WalletCore,
        stage: Stage,
        reply: SponsoredDeployReply,
    ) -> (Stage, SponsoredDeployStep) {
        match (stage, reply) {
            (Stage::Start, SponsoredDeployReply::Start) => self.start(core),
            (Stage::OfferChain, SponsoredDeployReply::Rpc { id, body }) if id == CLASS_READ_ID => {
                let on_chain = class_on_chain(&body, &self.context.class_hash);
                self.offer_after(core, on_chain)
            }
            (Stage::OfferQuote, SponsoredDeployReply::Http { outcome }) => {
                self.offer_quoted(&outcome)
            }
            (stage, reply) => self.submit_step(core, stage, reply),
        }
    }

    fn start(&self, core: &WalletCore) -> (Stage, SponsoredDeployStep) {
        if !self.session_current(core) {
            return (Stage::Closed, offer(DeploySponsorship::None));
        }
        let account = &self.context.account;
        let needs_chain = with_pending(&core.data_dir, |store, _| store.needs_chain(account));
        if needs_chain {
            let body = class_read(&account.address);
            let step = SponsoredDeployStep::Rpc {
                id: CLASS_READ_ID,
                body,
            };
            return (Stage::OfferChain, step);
        }
        self.offer_after(core, OnChain::Unknown)
    }

    /// The offer once the attempt is known (`deploySponsorship`).
    fn offer_after(&self, core: &WalletCore, on_chain: OnChain) -> (Stage, SponsoredDeployStep) {
        let time = self.context.time(core);
        let (state, readable) = attempt(&core.data_dir, &self.context.account, &time, on_chain);
        if state == AttemptState::Held {
            return (Stage::Closed, offer(DeploySponsorship::Held));
        }
        // An earlier attempt is never offered again, and an unreadable store may hide one.
        if state != AttemptState::None || !readable || !self.eligible {
            return (Stage::Closed, offer(DeploySponsorship::None));
        }
        match self.context.quote_request() {
            Some(request) => (Stage::OfferQuote, SponsoredDeployStep::Http { request }),
            None => (Stage::Closed, offer(DeploySponsorship::None)),
        }
    }

    /// Only the sponsor's exact quote is an offer; every other answer is no offer.
    fn offer_quoted(
        &self,
        outcome: &wallet_core::portfolio::wire::HttpOutcome,
    ) -> (Stage, SponsoredDeployStep) {
        if self.context.quoted(outcome) {
            (Stage::Offered, offer(DeploySponsorship::Available))
        } else {
            (Stage::Closed, offer(DeploySponsorship::None))
        }
    }
}

pub(crate) fn offer(sponsorship: DeploySponsorship) -> SponsoredDeployStep {
    SponsoredDeployStep::Offer {
        sponsorship,
        sponsor: SPONSOR.into(),
    }
}

pub(crate) fn failed(message: &str) -> SponsoredDeployStep {
    SponsoredDeployStep::Failed {
        message: message.into(),
    }
}

#[cfg(test)]
#[path = "sponsored_deploy_tests.rs"]
mod tests;
