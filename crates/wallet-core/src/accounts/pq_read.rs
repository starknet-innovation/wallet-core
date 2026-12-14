//! What the chain says about an account's post-quantum signer, as a sans-IO read (the
//! extension's `readPqObservation`): the endpoint's chain id is proved, then the class, scheme,
//! mode and (when protected) key are read at one pinned accepted block, re-pinned at most three
//! times when the node does not know the pin (`withPinnedBlock`).
//!
//! An account is protected only when it runs one of the wallet's post-quantum classes and
//! reports a known scheme and mode; another class, or scheme or mode zero, is unprotected.
//! Undeployed only on a positive contract-not-found (or a zero class) at the pinned block. Every
//! other answer (a node error, an unreadable reply, a wrong chain, a failed transport) ends the
//! read with an error, never a status: the extension's RPC failures propagate.

use serde_json::{json, Value};
use starknet_types_core::felt::Felt;

use super::pq::{PqMode, PqScheme};
use crate::kms::{selector, NetworkId};
use crate::nostr::safe_non_negative_integer;
use crate::rpc::{envelope, Request};
use crate::send::judge::{self, Answer, ChainAnswer, ClassValue};
use crate::{felt, Error};

const PINNED_READ_ATTEMPTS: u32 = 3;
const READ_FAILED: &str = "post-quantum account read failed";

/// The most requests one read sends, so a caller running several at once can give each its own
/// ids: the chain id, then the block, class, scheme, mode and key under each pin.
pub const MAX_REQUESTS: u64 = 1 + 5 * PINNED_READ_ATTEMPTS as u64;

/// The signer an account holds on chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqObservation {
    Protected {
        scheme: PqScheme,
        mode: PqMode,
        key: Vec<Felt>,
    },
    Unprotected,
    Undeployed,
}

#[derive(Debug, Clone)]
enum Phase {
    ChainId,
    Block {
        attempt: u32,
    },
    Class {
        attempt: u32,
        block: Felt,
    },
    Scheme {
        attempt: u32,
        block: Felt,
    },
    Mode {
        attempt: u32,
        block: Felt,
        scheme: u64,
    },
    Key {
        attempt: u32,
        block: Felt,
        scheme: PqScheme,
        mode: PqMode,
    },
    Done,
}

impl Phase {
    fn pinned(&self) -> Option<u32> {
        match self {
            Self::Class { attempt, .. }
            | Self::Scheme { attempt, .. }
            | Self::Mode { attempt, .. }
            | Self::Key { attempt, .. } => Some(*attempt),
            _ => None,
        }
    }
}

/// One read of one address; `outcome()` once finished.
#[derive(Debug, Clone)]
pub struct PqObservationRead {
    network: NetworkId,
    address: Felt,
    classes: Vec<Felt>,
    phase: Phase,
    pending: Option<u64>,
    next_id: u64,
    /// One past the last id this read may use.
    ids_end: u64,
    outcome: Option<Result<PqObservation, &'static str>>,
}

/// The first felt of a `starknet_call` result as a number (`Number(BigInt(result[0] ?? 0))`),
/// zero when empty; `None` when unreadable or past `u64`.
fn first_number(result: &Value) -> Option<u64> {
    match result.as_array()?.first() {
        None => Some(0),
        Some(value) => u64::try_from(felt::parse(value.as_str()?)?).ok(),
    }
}

/// `readPqPublicKey`: `[length, ...felts]`, the length matching.
fn key_felts(result: &Value) -> Option<Vec<Felt>> {
    let values = result.as_array()?;
    let (length, felts) = values.split_first()?;
    let length = usize::try_from(felt::parse(length.as_str()?)?).ok()?;
    if felts.len() != length {
        return None;
    }
    felts.iter().map(|v| felt::parse(v.as_str()?)).collect()
}

impl PqObservationRead {
    /// A read of `address` on `network`. `classes` are the post-quantum classes the wallet signs
    /// for there (Bramble's current class, and on Sepolia the original one too).
    pub fn new(network: NetworkId, address: Felt, classes: Vec<Felt>) -> Self {
        Self::starting_at(network, address, classes, 1)
    }

    /// A read whose requests take the ids `first_id..first_id + MAX_REQUESTS`.
    pub fn starting_at(
        network: NetworkId,
        address: Felt,
        classes: Vec<Felt>,
        first_id: u64,
    ) -> Self {
        Self {
            network,
            address,
            classes,
            phase: Phase::ChainId,
            pending: None,
            next_id: first_id,
            ids_end: first_id.saturating_add(MAX_REQUESTS),
            outcome: None,
        }
    }

    fn call(&self, block: &Felt, entrypoint: &str) -> Value {
        json!({
            "block_id": { "block_hash": felt::canonical(block) },
            "request": {
                "calldata": [],
                "contract_address": felt::canonical(&self.address),
                "entry_point_selector": felt::canonical(&selector(entrypoint)),
            },
        })
    }

    /// The next request, or `None` once finished.
    pub fn next_request(&mut self) -> Option<Request> {
        let (method, params) = match &self.phase {
            Phase::ChainId => ("starknet_chainId", json!([])),
            Phase::Block { .. } => ("starknet_blockHashAndNumber", json!([])),
            Phase::Class { block, .. } => (
                "starknet_getClassHashAt",
                json!({
                    "block_id": { "block_hash": felt::canonical(block) },
                    "contract_address": felt::canonical(&self.address),
                }),
            ),
            Phase::Scheme { block, .. } => ("starknet_call", self.call(block, "get_pq_scheme")),
            Phase::Mode { block, .. } => ("starknet_call", self.call(block, "get_pq_mode")),
            Phase::Key { block, .. } => ("starknet_call", self.call(block, "get_pq_public_key")),
            Phase::Done => return None,
        };
        let id = self.pending.unwrap_or(self.next_id);
        if self.pending.is_none() {
            // Unreachable while `MAX_REQUESTS` bounds the phases; a read past it fails rather
            // than take an id another read owns.
            if id >= self.ids_end {
                self.phase = Phase::Done;
                self.outcome = Some(Err(READ_FAILED));
                return None;
            }
            self.pending = Some(id);
            self.next_id += 1;
        }
        Some(Request::new(id, envelope(id, method, params)))
    }

    /// Judges the pending response; any other id is refused and leaves the read pending.
    pub fn accept_response(&mut self, id: u64, body: &str) -> Result<(), Error> {
        if self.pending != Some(id) {
            return Err(Error::rpc("response does not answer this request"));
        }
        self.pending = None;
        let phase = std::mem::replace(&mut self.phase, Phase::Done);
        match self.advance(phase, judge::answer(body, id)) {
            Ok(next) => self.phase = next,
            Err(reason) => self.outcome = Some(Err(reason)),
        }
        Ok(())
    }

    fn settle(&mut self, observation: PqObservation) -> Phase {
        self.outcome = Some(Ok(observation));
        Phase::Done
    }

    fn advance(&mut self, phase: Phase, answer: Option<Answer>) -> Result<Phase, &'static str> {
        if judge::block_not_found(&answer) {
            return match phase.pinned() {
                Some(attempt) if attempt + 1 < PINNED_READ_ATTEMPTS => Ok(Phase::Block {
                    attempt: attempt + 1,
                }),
                _ => Err(READ_FAILED),
            };
        }
        if let Phase::Class { attempt, block } = phase {
            return match judge::class_value(answer) {
                ClassValue::Undeployed => Ok(self.settle(PqObservation::Undeployed)),
                ClassValue::Class(class) if self.classes.contains(&class) => {
                    Ok(Phase::Scheme { attempt, block })
                }
                ClassValue::Class(_) => Ok(self.settle(PqObservation::Unprotected)),
                ClassValue::NodeError | ClassValue::Unreadable => Err(READ_FAILED),
            };
        }
        let Some(Answer::Result(result)) = answer else {
            return Err(READ_FAILED);
        };
        Ok(match phase {
            Phase::ChainId => match judge::chain(Some(Answer::Result(result)), self.network) {
                ChainAnswer::Match => Phase::Block { attempt: 0 },
                _ => return Err(READ_FAILED),
            },
            Phase::Block { attempt } => {
                let hash = result.get("block_hash").and_then(Value::as_str);
                let hash = hash.and_then(felt::parse_non_zero);
                let number = result
                    .get("block_number")
                    .and_then(safe_non_negative_integer);
                match (hash, number) {
                    (Some(block), Some(_)) => Phase::Class { attempt, block },
                    _ => return Err(READ_FAILED),
                }
            }
            Phase::Scheme { attempt, block } => Phase::Mode {
                attempt,
                block,
                scheme: first_number(&result).ok_or(READ_FAILED)?,
            },
            Phase::Mode {
                attempt,
                block,
                scheme,
            } => {
                let mode = first_number(&result).ok_or(READ_FAILED)?;
                match (PqScheme::from_id(scheme), PqMode::from_id(mode)) {
                    (Some(scheme), Some(mode)) => Phase::Key {
                        attempt,
                        block,
                        scheme,
                        mode,
                    },
                    _ => self.settle(PqObservation::Unprotected),
                }
            }
            Phase::Key { scheme, mode, .. } => {
                let key = key_felts(&result).ok_or(READ_FAILED)?;
                self.settle(PqObservation::Protected { scheme, mode, key })
            }
            Phase::Class { .. } | Phase::Done => Phase::Done,
        })
    }

    /// The host could not complete the pending request: the read fails.
    pub fn transport_failed(&mut self, id: u64) {
        if self.pending == Some(id) {
            self.pending = None;
            self.phase = Phase::Done;
            self.outcome = Some(Err(READ_FAILED));
        }
    }

    pub fn finished(&self) -> bool {
        matches!(self.phase, Phase::Done)
    }

    /// The observation once finished, or the read's failure; `None` while pending.
    pub fn outcome(&self) -> Option<Result<PqObservation, Error>> {
        self.outcome
            .clone()
            .map(|outcome| outcome.map_err(Error::rpc))
    }
}

#[cfg(test)]
#[path = "pq_read_tests.rs"]
mod tests;
