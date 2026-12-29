//! The STRK20 maturity contract: which privacy write a scope (account, network, pool) last made,
//! as the extension's `policy/maturity.ts` defines it, the refusals a prior write's unknown
//! outcome raises, and the live-send registry its runtime keeps in memory
//! (`official-sdk-maturity.ts` `liveSends` and the per-scope submission queue).
//!
//! The records persist through `maturity_store`; a `submitting` record is resolved by
//! `maturity_resolve`; a proof-bearing plan claims the scope, journals its signed write and
//! records the answer in `plan_proof`. Nothing here is secret: hashes, addresses, nonces and pool
//! storage slots all go on chain.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};

use crate::history::explorer::activity_account_id;
use crate::host::{Clock, Storage};
use crate::{felt, Felt, NetworkId};

/// `STRK20_SERVICE_UNAVAILABLE`.
pub const SERVICE_UNAVAILABLE: &str = "strk20 services unavailable";
/// `STRK20_PRIOR_WRITE_UNRESOLVED`.
pub const PRIOR_WRITE_UNRESOLVED: &str =
    "strk20 services unavailable: an earlier private transaction from this account may still be in progress";
/// `STRK20_PRIOR_WRITE_STRANDED`.
pub const PRIOR_WRITE_STRANDED: &str = "strk20 services unavailable: an earlier private transaction from this account may still be in progress, and no check can confirm it";

/// Why a privacy write is refused before anything is signed. Each reads as the extension's
/// message, which the wallet maps to its copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MaturityRefusal {
    /// `STRK20_SERVICE_UNAVAILABLE`: a read failed, or the prior write reverted (and was
    /// released).
    #[error("strk20 services unavailable")]
    ServiceUnavailable,
    /// `STRK20_PRIOR_WRITE_UNRESOLVED`: an earlier write may still land; a later check can clear it.
    #[error("{}", PRIOR_WRITE_UNRESOLVED)]
    Unresolved,
    /// `STRK20_PRIOR_WRITE_STRANDED`: an earlier write may still land and nothing on chain can
    /// show otherwise; only the person's "Unlock anyway" (`release_pending_write`) ends it.
    #[error("{}", PRIOR_WRITE_STRANDED)]
    Stranded,
    /// `strk20WaitExceeded("waiting for pool maturity", budget)`: the proving-block wait ran past
    /// its wall-clock budget, in whole seconds rounded as `Math.round` does.
    #[error("strk20 services unavailable: waiting for pool maturity did not finish within {0} s")]
    WaitExceeded(u64),
}

impl MaturityRefusal {
    /// The budget refusal for a budget of `budget_ms`.
    pub fn wait_exceeded(budget_ms: u64) -> Self {
        Self::WaitExceeded(budget_ms.saturating_add(500) / 1_000)
    }
}

/// `Strk20MaturityScope`: the account id (`<networkId>:<canonical address>`), its network and
/// the pool. A proof-bearing plan derives it from its own account and pool (`MaturityScope::of`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaturityScope {
    pub account_id: String,
    pub network: NetworkId,
    pub pool: Felt,
}

impl MaturityScope {
    /// The scope of `address`'s writes to `pool` on `network`.
    pub fn of(network: NetworkId, address: &Felt, pool: Felt) -> Option<Self> {
        let account_id = activity_account_id(network, felt::canonical(address)).ok()?;
        Some(Self {
            account_id,
            network,
            pool,
        })
    }

    /// The runtime's `scopeKey`: `accountId|networkId|canonical pool`.
    pub fn key(&self) -> String {
        format!(
            "{}|{}|{}",
            self.account_id,
            self.network.catalog_id(),
            felt::canonical(&self.pool)
        )
    }
}

/// `Strk20SignedSubmission`: a signed write's public identity, journaled before it is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedSubmission {
    pub transaction_hash: Felt,
    pub sender: Felt,
    pub nonce: Felt,
}

/// `Strk20SubmissionRoute`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// Signed by the account itself: its journal names the signed write before it leaves, so an
    /// `Account` claim with no identity provably sent nothing.
    Account,
    /// Built and sent by the private relay, which reports the hash only in its answer. Nothing
    /// in the core creates one yet (the paymaster route comes later); the store keeps and
    /// resolves them because the extension's store holds them.
    Relay,
}

/// A `submitting` record: what is known of a write between its claim and its answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    /// Signed: resolved on chain by its hash, sender and nonce.
    Signed(SignedSubmission),
    /// A relay attempt retains slot evidence even after the relay reports a hash.
    Relay {
        attempt: Felt,
        call_hash: Felt,
        slots: Vec<Felt>,
        transaction_hash: Option<Felt>,
    },
    /// Not signed (yet). `route: None` is a claim written before routes were recorded, treated
    /// like a relay claim. Only a `Relay` claim carries `WriteOnce` slots: sorted (as strings),
    /// distinct, canonical, non-zero, at most `MAX_RELAY_CLAIM_SLOTS`.
    Unsigned {
        route: Option<Route>,
        write_once_slots: Option<Vec<Felt>>,
    },
}

/// `Strk20MaturityRecord`: the scope's latest privacy write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaturityRecord {
    /// Persisted before the broadcast boundary, so a lost answer never reads as a clean scope.
    Submitting(Claim),
    /// Broadcast and accepted by the node; `accepted_block` once its receipt was read.
    Submitted {
        transaction_hash: Felt,
        accepted_block: Option<u64>,
    },
    /// A relay claim released because a `WriteOnce` slot was set in this L1-finalized block: a
    /// floor every later proof must be past (mc-wallet #668).
    Released { accepted_block: u64 },
}

impl MaturityRecord {
    /// `maturityRecordNamesHash`: a `submitting` or `submitted` record naming `hash`.
    pub fn names_hash(&self, hash: &Felt) -> bool {
        match self {
            Self::Submitting(Claim::Signed(signed)) => signed.transaction_hash == *hash,
            Self::Submitted {
                transaction_hash, ..
            } => transaction_hash == hash,
            _ => false,
        }
    }

    /// `isUnsignedAccountClaim`.
    pub fn is_unsigned_account_claim(&self) -> bool {
        matches!(
            self,
            Self::Submitting(Claim::Unsigned {
                route: Some(Route::Account),
                ..
            })
        )
    }

    /// `isRelayClaimWithSlots`: the relay claim that recorded exactly `slots`.
    pub fn is_relay_claim_with(&self, slots: &[Felt]) -> bool {
        matches!(
            self,
            Self::Submitting(Claim::Unsigned {
                route: Some(Route::Relay),
                write_once_slots: Some(recorded),
            }) if recorded == slots
        )
    }
}

/// The extension's `liveSends` and per-scope submission queue, as one in-memory registry the
/// host keeps for the process (one per wallet, shared by every plan through `PlanHost`).
///
/// The extension serialises its sends per scope with promise tails and marks a scope live from
/// its claim to its settled broadcast. The core cannot wait on another thread, so a second send
/// on a live scope is refused (`MaturityRefusal::Unresolved`) instead of queued; the host may try
/// again once the first has ended. A claim lives exactly as long as its `LiveClaim`, so a plan
/// dropped mid-send (dismissed, its process killed) frees its scope as the extension's settled
/// promise does.
#[derive(Debug, Default)]
pub struct LiveSends(Mutex<BTreeSet<String>>);

/// One scope's live send, held by the plan that claimed it; dropping it frees the scope.
#[derive(Debug)]
pub struct LiveClaim {
    sends: Arc<LiveSends>,
    key: String,
}

impl LiveSends {
    /// Claims `scope` for one send, or `None` while another send holds it.
    pub fn claim(self: &Arc<Self>, scope: &MaturityScope) -> Option<LiveClaim> {
        let key = scope.key();
        let mut live = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        live.insert(key.clone()).then(|| LiveClaim {
            sends: Arc::clone(self),
            key,
        })
    }

    /// Whether a send holds `scope`: `ownedByLiveSend` for a resolution run outside a claim.
    pub fn is_live(&self, scope: &MaturityScope) -> bool {
        let live = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        live.contains(&scope.key())
    }
}

impl LiveClaim {
    /// Whole-file recovery can proceed only when the unlock owns the sole claim.
    pub(super) fn is_only_claim(&self) -> bool {
        self.sends
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
            == 1
    }

    /// Whether this is the claim on `scope`.
    pub fn is_for(&self, scope: &MaturityScope) -> bool {
        self.key == scope.key()
    }

    /// Whether the claim excludes other sends in the active host's registry.
    pub(crate) fn is_held_by(&self, live: &Arc<LiveSends>) -> bool {
        Arc::ptr_eq(&self.sends, live)
    }
}

impl Drop for LiveClaim {
    fn drop(&mut self) {
        let mut live = self.sends.0.lock().unwrap_or_else(PoisonError::into_inner);
        live.remove(&self.key);
    }
}

/// What a proof-bearing plan borrows from its wallet (`PlanHost::maturity`): the storage the
/// maturity store lives in, the live-send registry, and the host's monotonic clock the wait's
/// budget is measured on.
///
/// Host contract: calls on one storage are not concurrent. Each store operation is one read and
/// one write, and its comparison is atomic only if nothing else touches the key in between (the
/// extension runs them as one queued mutation; mobile holds one lock around the wallet).
#[derive(Clone, Copy)]
pub struct MaturityHost<'a> {
    pub storage: &'a dyn Storage,
    pub live: &'a Arc<LiveSends>,
    pub clock: &'a dyn Clock,
}
