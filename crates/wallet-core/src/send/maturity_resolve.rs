//! Resolving a `submitting` record whose send lost its answer: the extension's
//! `official-sdk-maturity-resolution.ts` (`settleSubmitting`) as a sans-IO piece. `Resolver` asks
//! for reads and judges every answer as untrusted; `settle` applies its verdict to the store
//! through the conditional writes, so a record a newer send wrote meanwhile survives.
//!
//! The release rule, in full. A record is released only when its write provably cannot change
//! pool state:
//! - an unsigned `account` claim no live send owns (the account route journals the signed
//!   identity before the write leaves, so nothing signed left);
//! - a signed write the node reports REJECTED;
//! - a signed write the node does not know, whose sender's nonce is already past it at
//!   `latest - depth`, and which a second lookup after that still misses (a nonce is spent once).
//!
//! A signed write the node reports accepted or reverted is followed to its receipt as a submitted
//! write; a pending or pre-confirmed one is followed without rewriting its marker, which alone
//! carries the nonce the spent-nonce proof needs (mc-wallet #474 item 2). A `relay` claim is
//! released only once one of its `WriteOnce` slots reads non-zero in the latest block the node
//! reports ACCEPTED_ON_L1 at or below `latest - depth`, read at that block's hash: depth alone is
//! not finality, Starknet has reorganised deeper (mc-wallet #668). It becomes a `released` floor
//! at that block. A relay claim with no slots, or a claim with no route, is `Stranded`. Anything
//! else, including any failed or malformed read, stays closed as `Unresolved`.

use serde_json::Value;

use super::judge::{self, Answer, Observation, TxStatus};
use super::maturity::{Claim, MaturityRecord, MaturityRefusal, MaturityScope, Route};
use super::maturity_store::{MaturityStore, MAX_SAFE_INTEGER};
use super::proof_invoke::PriorWrite;
use super::rpc_bodies;
use crate::js::felt::{canonical_felt, is_stark_field_element};
use crate::{felt, Felt};

#[path = "maturity_relay_receipt.rs"]
mod relay_receipt;

/// `MAX_FINALITY_PROBES`: the binary search for the latest L1-finalized block stops here, so a
/// node cannot keep it searching.
pub const MAX_FINALITY_PROBES: u32 = 64;

/// A read the resolution asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveRead {
    Status(Felt),
    RelayTrace(Felt),
    RelayReceipt(Felt),
    BlockNumber,
    NonceAt {
        address: Felt,
        block: u64,
    },
    BlockAt(u64),
    /// A pool slot, at the block whose hash the node gave (sent as `canonicalFelt` spelled it).
    StorageAt {
        contract: Felt,
        key: Felt,
        block_hash: String,
    },
}

impl ResolveRead {
    /// Its JSON-RPC body under `id`.
    pub fn body(&self, id: u64) -> String {
        match self {
            Self::Status(hash) => rpc_bodies::transaction_status(id, hash),
            Self::RelayTrace(hash) => rpc_bodies::transaction_trace(id, hash),
            Self::RelayReceipt(hash) => rpc_bodies::transaction_receipt(id, hash),
            Self::BlockNumber => rpc_bodies::block_number(id),
            Self::NonceAt { address, block } => rpc_bodies::nonce_at_number(id, address, *block),
            Self::BlockAt(number) => rpc_bodies::block_at_number(id, *number),
            Self::StorageAt {
                contract,
                key,
                block_hash,
            } => rpc_bodies::storage_at(id, contract, key, block_hash),
        }
    }
}

/// What the chain showed, for `settle` to apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// A signed write that can never land: rejected, or dropped past its spent nonce.
    Dropped(Felt),
    /// A signed write the node reports accepted or reverted: followed to its receipt.
    Landed(Felt),
    /// Pending or pre-confirmed: followed without rewriting its signed marker.
    InFlight(Felt),
    /// An unsigned `account` claim no live send owns.
    Unsigned,
    /// A relay attempt whose exact call succeeded, or whose slot was set at L1 finality.
    RelayAttemptFloor {
        attempt: Felt,
        block: u64,
    },
    /// A finalized slot prevents this relay call from applying again.
    RelayFloor {
        slots: Vec<Felt>,
        block: u64,
    },
    Refused(MaturityRefusal),
}

/// The next thing the resolution needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveStep {
    Read(ResolveRead),
    Done(Resolution),
}

/// `SignedOutcome`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lookup {
    Dropped,
    InFlight,
    Landed,
    Rejected,
    Unknown,
}

/// `lookUp`: one status answer. Only "transaction hash not found" counts as dropped; any other
/// node error, a missing reply, or a `null` result is unknown.
fn lookup(answer: Option<Answer>) -> Lookup {
    match answer {
        Some(Answer::Result(Value::Null)) | None => Lookup::Unknown,
        Some(Answer::Error { code, ref text, .. })
            if code != Some(29) && !text.contains("transaction hash not found") =>
        {
            Lookup::Unknown
        }
        answer => match judge::status(answer) {
            Observation::NotFound => Lookup::Dropped,
            Observation::Unknown => Lookup::Unknown,
            Observation::Found { status, .. } => match status {
                TxStatus::Rejected => Lookup::Rejected,
                TxStatus::Accepted | TxStatus::Reverted => Lookup::Landed,
                TxStatus::Pending | TxStatus::Preconfirmed => Lookup::InFlight,
            },
        },
    }
}

/// `latest - depth` when the answer is a block number past `depth` (`settled < 0` is unknown).
fn settled_block(answer: Option<Answer>, depth: u64) -> Option<u64> {
    judge::block_number(answer)
        .filter(|latest| *latest <= MAX_SAFE_INTEGER)?
        .checked_sub(depth)
}

/// An untrusted felt answer (`chainNonce`, a storage value): a string whose `canonicalFelt` is a
/// field element. A decimal string passes, as `BigInt` reads it; a number or a value past the
/// field does not.
fn chain_felt(answer: Option<Answer>) -> Option<Felt> {
    let Some(Answer::Result(Value::String(text))) = answer else {
        return None;
    };
    let canonical = canonical_felt(&text)?;
    is_stark_field_element(&canonical)
        .then(|| felt::parse(&canonical))
        .flatten()
}

/// `finalizedAt`: the block if the node reports it ACCEPTED_ON_L1 under its own number with a
/// hash `canonicalFelt` reads; `Ok(None)` when it does not; `Err` for an error or no reply (the
/// extension's throw, which keeps the claim closed).
fn finalized(answer: Option<Answer>, number: u64) -> Result<Option<String>, ()> {
    let Some(Answer::Result(block)) = answer else {
        return Err(());
    };
    let final_here = block.get("status").and_then(Value::as_str) == Some("ACCEPTED_ON_L1")
        && block.get("block_number").and_then(Value::as_u64) == Some(number);
    let hash = block
        .get("block_hash")
        .and_then(Value::as_str)
        .and_then(canonical_felt);
    Ok(hash.filter(|_| final_here))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    FirstLookup,
    SettledBlock,
    Nonce,
    SecondLookup,
    RelayTrace,
    RelayReceipt,
    RelayReceiptSlot {
        block: u64,
    },
    Ceiling,
    Top(u64),
    /// `low`, `high` (signed: the search may end at `high = -1`), probes made, best so far.
    Search {
        low: i64,
        high: i64,
        probes: u32,
        found: Option<(String, u64)>,
    },
    Slots {
        hash: String,
        block: u64,
        index: usize,
    },
}

/// One `submitting` record's resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolver {
    pool: Felt,
    depth: u64,
    claim: Claim,
    owned_by_live_send: bool,
    phase: Phase,
}

impl Resolver {
    /// `settleSubmitting` for `claim` on `scope`. `owned_by_live_send` is whether a send other
    /// than the caller holds the scope (`LiveSends::is_live`); a plan resolving inside its own
    /// claim passes `false`, since its claim excludes every other send. `depth` is the wallet's
    /// `PROVING_BLOCK_DEPTH` (`Maturity::depth`).
    pub fn new(scope: &MaturityScope, claim: Claim, owned_by_live_send: bool, depth: u64) -> Self {
        Self {
            pool: scope.pool,
            depth,
            claim,
            owned_by_live_send,
            phase: Phase::FirstLookup,
        }
    }

    fn done(resolution: Resolution) -> ResolveStep {
        ResolveStep::Done(resolution)
    }

    fn unresolved() -> ResolveStep {
        Self::done(Resolution::Refused(MaturityRefusal::Unresolved))
    }

    fn read(&mut self, phase: Phase, read: ResolveRead) -> ResolveStep {
        self.phase = phase;
        ResolveStep::Read(read)
    }

    /// The first read, or the verdict when none is needed.
    pub fn start(&mut self) -> ResolveStep {
        match &self.claim {
            Claim::Signed(signed) => {
                let hash = signed.transaction_hash;
                self.read(Phase::FirstLookup, ResolveRead::Status(hash))
            }
            Claim::Unsigned { .. } | Claim::Relay { .. } if self.owned_by_live_send => {
                Self::unresolved()
            }
            Claim::Relay {
                transaction_hash: Some(hash),
                ..
            } => self.read(Phase::RelayTrace, ResolveRead::RelayTrace(*hash)),
            Claim::Relay { .. } => self.read(Phase::Ceiling, ResolveRead::BlockNumber),
            Claim::Unsigned {
                route: Some(Route::Relay),
                write_once_slots: Some(_),
            } => self.read(Phase::Ceiling, ResolveRead::BlockNumber),
            Claim::Unsigned {
                route: Some(Route::Account),
                ..
            } => Self::done(Resolution::Unsigned),
            Claim::Unsigned { .. } => Self::done(Resolution::Refused(MaturityRefusal::Stranded)),
        }
    }

    /// The answer to the last read (`None`: no usable reply).
    pub fn on_reply(&mut self, answer: Option<Answer>) -> ResolveStep {
        match (self.claim.clone(), self.phase.clone()) {
            (Claim::Signed(signed), phase) => {
                let hash = signed.transaction_hash;
                match phase {
                    Phase::FirstLookup => match lookup(answer) {
                        Lookup::Dropped => self.read(Phase::SettledBlock, ResolveRead::BlockNumber),
                        outcome => Self::verdict(outcome, hash),
                    },
                    Phase::SettledBlock => match settled_block(answer, self.depth) {
                        Some(block) => {
                            let address = signed.sender;
                            self.read(Phase::Nonce, ResolveRead::NonceAt { address, block })
                        }
                        None => Self::unresolved(),
                    },
                    Phase::Nonce => match chain_felt(answer) {
                        Some(spent) if spent > signed.nonce => {
                            self.read(Phase::SecondLookup, ResolveRead::Status(hash))
                        }
                        _ => Self::unresolved(),
                    },
                    Phase::SecondLookup => Self::verdict(lookup(answer), hash),
                    _ => Self::unresolved(),
                }
            }
            (
                Claim::Unsigned {
                    write_once_slots: Some(slots),
                    ..
                },
                phase,
            ) => self.on_relay_reply(&slots, phase, answer),
            (
                Claim::Relay {
                    slots,
                    transaction_hash,
                    call_hash,
                    attempt,
                },
                phase,
            ) => {
                if let Some(hash) = transaction_hash {
                    return self.on_relay_hash_reply(
                        relay_receipt::Evidence {
                            hash,
                            call_hash,
                            attempt,
                            slots: &slots,
                        },
                        phase,
                        answer,
                    );
                }
                self.on_relay_reply(&slots, phase, answer)
            }
            (Claim::Unsigned { .. }, _) => Self::unresolved(),
        }
    }

    fn verdict(outcome: Lookup, hash: Felt) -> ResolveStep {
        Self::done(match outcome {
            Lookup::Dropped | Lookup::Rejected => Resolution::Dropped(hash),
            Lookup::Landed => Resolution::Landed(hash),
            Lookup::InFlight => Resolution::InFlight(hash),
            Lookup::Unknown => Resolution::Refused(MaturityRefusal::Unresolved),
        })
    }

    fn on_relay_reply(
        &mut self,
        slots: &[Felt],
        phase: Phase,
        answer: Option<Answer>,
    ) -> ResolveStep {
        match phase {
            Phase::Ceiling => match settled_block(answer, self.depth) {
                Some(ceiling) => self.read(Phase::Top(ceiling), ResolveRead::BlockAt(ceiling)),
                None => Self::unresolved(),
            },
            Phase::Top(ceiling) => match finalized(answer, ceiling) {
                Ok(Some(hash)) => self.read_slot(slots, hash, ceiling, 0),
                Ok(None) => {
                    let high = i64::try_from(ceiling).map_or(-1, |c| c - 1);
                    self.search(slots, 0, high, 0, None)
                }
                Err(()) => Self::unresolved(),
            },
            Phase::Search {
                low,
                high,
                probes,
                found,
            } => {
                let middle = low + (high - low) / 2;
                let Ok(number) = u64::try_from(middle) else {
                    return Self::unresolved();
                };
                match finalized(answer, number) {
                    Ok(Some(hash)) => {
                        self.search(slots, middle + 1, high, probes, Some((hash, number)))
                    }
                    Ok(None) => self.search(slots, low, middle - 1, probes, found),
                    Err(()) => Self::unresolved(),
                }
            }
            Phase::Slots { hash, block, index } => match chain_felt(answer) {
                Some(value) if value != Felt::ZERO => Self::done(match self.claim {
                    Claim::Relay { attempt, .. } => {
                        Resolution::RelayAttemptFloor { attempt, block }
                    }
                    _ => Resolution::RelayFloor {
                        slots: slots.to_vec(),
                        block,
                    },
                }),
                Some(_) => self.read_slot(slots, hash, block, index + 1),
                None => Self::unresolved(),
            },
            _ => Self::unresolved(),
        }
    }

    /// `latestFinalized`'s loop: probe the middle while probes remain and the range is not empty;
    /// a search that ran out of probes finds nothing.
    fn search(
        &mut self,
        slots: &[Felt],
        low: i64,
        high: i64,
        probes: u32,
        found: Option<(String, u64)>,
    ) -> ResolveStep {
        if probes < MAX_FINALITY_PROBES && low <= high {
            let middle = low + (high - low) / 2;
            let Ok(number) = u64::try_from(middle) else {
                return Self::unresolved();
            };
            let phase = Phase::Search {
                low,
                high,
                probes: probes + 1,
                found,
            };
            return self.read(phase, ResolveRead::BlockAt(number));
        }
        match found {
            Some((hash, block)) if low > high => self.read_slot(slots, hash, block, 0),
            _ => Self::unresolved(),
        }
    }

    /// `spentSlotBlock`'s loop: each slot in order, at the finalized block's hash.
    fn read_slot(&mut self, slots: &[Felt], hash: String, block: u64, index: usize) -> ResolveStep {
        let Some(key) = slots.get(index).copied() else {
            return Self::unresolved();
        };
        let read = ResolveRead::StorageAt {
            contract: self.pool,
            key,
            block_hash: hash.clone(),
        };
        self.read(Phase::Slots { hash, block, index }, read)
    }
}

/// `clearedMeanwhile`: after a conditional release the store refused, proceed only if another
/// check already left the scope clean.
fn cleared_meanwhile(
    store: &MaturityStore<'_>,
    scope: &MaturityScope,
) -> Result<Option<PriorWrite>, MaturityRefusal> {
    match store.read(scope) {
        Ok(None) => Ok(None),
        _ => Err(MaturityRefusal::Unresolved),
    }
}

/// Applies a resolution to the store: the prior write a proof must wait past (`None`: none), or
/// the refusal. Every release is conditional on the record still being the one resolved.
pub fn settle(
    store: &MaturityStore<'_>,
    scope: &MaturityScope,
    resolution: Resolution,
) -> Result<Option<PriorWrite>, MaturityRefusal> {
    let applied = match resolution {
        Resolution::Refused(refusal) => return Err(refusal),
        Resolution::InFlight(hash) => return Ok(Some(PriorWrite::Submitted(hash))),
        Resolution::Dropped(hash) => store
            .replace_if_current_hash(scope, &hash, None)
            .map(|done| done.then_some(None)),
        Resolution::Landed(hash) => {
            let next = MaturityRecord::Submitted {
                transaction_hash: hash,
                accepted_block: None,
            };
            store
                .replace_if_current_hash(scope, &hash, Some(&next))
                .map(|done| done.then_some(Some(PriorWrite::Submitted(hash))))
        }
        Resolution::Unsigned => store
            .release_unsigned(scope)
            .map(|done| done.then_some(None)),
        Resolution::RelayAttemptFloor { attempt, block } => store
            .mutate(
                scope,
                |current| {
                    matches!(current, Some(MaturityRecord::Submitting(Claim::Relay {
                    attempt: current, ..
                })) if *current == attempt)
                },
                Some(&MaturityRecord::Released {
                    accepted_block: block,
                }),
            )
            .map(|done| done.then_some(Some(PriorWrite::Accepted(block)))),
        Resolution::RelayFloor { slots, block } => store
            .release_relay_claim(scope, &slots, block)
            .map(|done| done.then_some(Some(PriorWrite::Accepted(block)))),
    };
    match applied {
        Ok(Some(prior)) => Ok(prior),
        Ok(None) => cleared_meanwhile(store, scope),
        Err(_) => Err(MaturityRefusal::Unresolved),
    }
}

#[cfg(test)]
#[path = "maturity_resolve_tests.rs"]
mod tests;
