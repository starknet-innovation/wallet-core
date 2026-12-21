//! Open Argent intents whose nonce the account has already spent: the extension's
//! `multisig-consumed-nonce.ts` (`resolveConsumedNonceIntents`, Bramble #1227).
//!
//! A co-signer can finish a frozen hash and send it from their own copy while this wallet still
//! holds the intent `collecting` or `ready`. The nonce moving is not proof that this hash was the
//! one: only a seen accepted or in-flight answer for the exact prepared hash records it
//! submitted. Sans-IO, as `multisig_stale`: the wallet reads the nonce, the hash's status and its
//! activity row; [`settle_consumed`] judges them, and the wallet stores and journals.

use starknet_types_core::felt::Felt;

use super::judge::{TxStatus, NOT_FOUND_FAILURE_THRESHOLD};
use super::multisig_intent::{IntentState, SigningIntent, StaleOutcome, StaleReason};
use super::multisig_stale::{fully_signed, nonce_moved_past, SignedHash};

/// What the activity log already holds for the prepared hash (`priorStatus`), asked only when
/// the node says it has no record of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prior {
    Accepted,
    Reverted,
    /// No row, or one in any other status.
    Other,
    /// The log could not be read.
    Unread,
}

/// What [`settle_consumed`] decided: the intent to store, if it changed, and whether the hash is
/// filed as observed (its approvals, then an activity row only when none holds it) first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consumed {
    pub store: Option<SigningIntent>,
    pub journal: bool,
}

/// `awaitsConsumedNonce`: open intents, and stale ones still short of the threshold whose
/// outcome a later sighting can still settle: none yet, or `RejectedNonceUnused`, which claims
/// nothing else was sent at the nonce and so no longer holds once it moves (full sets are
/// `recover_stale`'s, which skips short ones).
pub fn awaits_consumed_nonce(intent: &SigningIntent) -> bool {
    match intent.state {
        IntentState::Collecting | IntentState::Ready => true,
        IntentState::Stale => {
            matches!(
                intent.stale_outcome,
                None | Some(StaleOutcome::RejectedNonceUnused)
            ) && !fully_signed(intent)
        }
        _ => false,
    }
}

/// Whether a refresh that read `nonce` asks about `intent`'s prepared hash: it awaits a consumed
/// nonce and the account's nonce is strictly past its own. An unparseable nonce is not.
pub fn consumed(intent: &SigningIntent, nonce: &Felt) -> bool {
    awaits_consumed_nonce(intent) && nonce_moved_past(nonce, &intent.prepared.nonce)
}

/// `settleConsumedNonceIntent` for an intent [`consumed`] picked, given what the chain said about
/// its prepared hash. `prior` is read only for a not-found.
///
/// - Seen accepted or in flight: submitted with its prepared hash, journaled.
/// - Seen rejected or reverted with every signature: stale (`Nonce`), left to `recover_stale`
///   for its outcome. Short of the threshold: stale with that outcome, a revert journaled.
/// - Not found: an accepted row records it submitted (not journaled again), a reverted row
///   settles it reverted, otherwise one more miss; the third marks it stale (`Nonce`).
/// - A failed read, an odd answer or an unread log: nothing.
pub fn settle_consumed(
    intent: &SigningIntent,
    chain: SignedHash,
    prior: impl FnOnce() -> Prior,
) -> Consumed {
    let (store, journal) = match chain {
        SignedHash::Unknown | SignedHash::Found { seen: false, .. } => (None, false),
        SignedHash::Absent => match prior() {
            Prior::Unread => (None, false),
            Prior::Accepted => (Some(executed(intent)), false),
            Prior::Reverted => (Some(outcome(intent, StaleOutcome::Reverted)), false),
            Prior::Other => (missed(intent), false),
        },
        SignedHash::Found { status, .. } => match status {
            TxStatus::Accepted | TxStatus::Pending | TxStatus::Preconfirmed => {
                (Some(executed(intent)), true)
            }
            TxStatus::Rejected | TxStatus::Reverted if fully_signed(intent) => {
                (nonce_spent(intent), false)
            }
            TxStatus::Rejected => (Some(outcome(intent, StaleOutcome::Rejected)), false),
            TxStatus::Reverted => (Some(outcome(intent, StaleOutcome::Reverted)), true),
        },
    };
    Consumed { store, journal }
}

/// `recordExecutedIntent`: submitted under its prepared hash, with no tally, reason or outcome.
fn executed(intent: &SigningIntent) -> SigningIntent {
    SigningIntent {
        broadcast_transaction_hash: Some(intent.prepared.transaction_hash.clone()),
        not_found_count: None,
        stale_outcome: None,
        stale_reason: None,
        state: IntentState::Submitted,
        ..intent.clone()
    }
}

/// `markNonceConsumed`: stale (`Nonce`), unless a `Config` or `Nonce` reason is already recorded.
fn nonce_spent(intent: &SigningIntent) -> Option<SigningIntent> {
    let recorded = intent.state == IntentState::Stale
        && matches!(
            intent.stale_reason,
            Some(StaleReason::Config | StaleReason::Nonce)
        );
    (!recorded).then(|| intent.marked_stale(StaleReason::Nonce))
}

/// `markOutcome`: stale with `outcome`, its reason `Config` if recorded, otherwise `Nonce`.
fn outcome(intent: &SigningIntent, outcome: StaleOutcome) -> SigningIntent {
    let reason = match intent.stale_reason {
        Some(StaleReason::Config) => StaleReason::Config,
        _ => StaleReason::Nonce,
    };
    SigningIntent {
        stale_outcome: Some(outcome),
        ..intent.marked_stale(reason)
    }
}

/// `noteMiss`: one not-found is ordinary noise, so an open intent keeps a tally and the miss that
/// reaches the activity threshold marks it stale. A stale one is left as it is.
fn missed(intent: &SigningIntent) -> Option<SigningIntent> {
    if !matches!(intent.state, IntentState::Collecting | IntentState::Ready) {
        return None;
    }
    let misses = intent.not_found_count.unwrap_or(0) + 1;
    if misses >= NOT_FOUND_FAILURE_THRESHOLD {
        return nonce_spent(intent);
    }
    Some(SigningIntent {
        not_found_count: Some(misses),
        ..intent.clone()
    })
}

#[cfg(test)]
#[path = "multisig_consumed_tests.rs"]
mod tests;
