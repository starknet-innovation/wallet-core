//! Who controls a deployed account, read from one source for an import by pasted address
//! (issue 398), reproducing the extension's `getAccountOwner`
//! (`starknet/src/transactions/account-owner.ts`). Sans-IO: the core builds each JSON-RPC body
//! and judges each reply; the host only moves bytes.
//!
//! The read proves the endpoint's chain, pins one accepted block and asks every question at it:
//! the live class, then the family's own reader for a class the caller's table lists (Argent
//! `get_owner_type` on a signer-array release, which must be 0, then `get_owner`; Braavos the
//! first Stark signer of `get_signers`). A pinned block the endpoint has not seen (JSON-RPC 24)
//! re-pins, three attempts in all. Any other failure or malformed reply is unreadable, never a
//! verdict. One source proves nothing on its own: the caller corroborates two
//! ([`same_reading`]).

use serde_json::{json, Value};
use starknet_types_core::felt::Felt;

use super::AccountFamily;
use crate::kms::NetworkId;
use crate::rpc::{envelope, Request, MAX_RESPONSE_BYTES};
use crate::send::judge::{self, Answer, ChainAnswer, ClassValue};
use crate::send::plan_probe::{braavos_signers, GET_OWNER, GET_OWNER_TYPE, GET_SIGNERS};
use crate::{felt, Error};

const PINNED_READ_ATTEMPTS: u32 = 3;

/// One class the caller's table lists, with the reader its family needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerClass {
    pub class_hash: Felt,
    pub family: AccountFamily,
    /// An Argent release with signer types (`argent-signer-array`): its owner type is read.
    pub signer_array: bool,
}

/// `AccountOwnerReading`: what one source says controls the address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerReading {
    NotDeployed,
    /// The caller's own account class (Bramble's OpenZeppelin): its scan finds it, not this.
    BrambleAccount,
    UnsupportedClass,
    /// Another kind of signer controls it: the Argent owner type, or `None` for a Braavos
    /// account with no Stark signer.
    NonStarkOwner {
        family: AccountFamily,
        owner_type: Option<Felt>,
    },
    Owner {
        family: AccountFamily,
        class_hash: Felt,
        owner: Felt,
    },
}

/// `sameReading`: both absent, both refused the same way, or the same family, class and owner.
pub fn same_reading(left: &OwnerReading, right: &OwnerReading) -> bool {
    left == right
}

#[derive(Debug, Clone)]
enum Phase {
    ChainId,
    Block,
    Class(String),
    OwnerType(String, Felt),
    Owner(String, Felt),
    Signers(String, Felt),
    Done(Option<OwnerReading>),
}

/// One source's read of one address.
#[derive(Debug, Clone)]
pub struct OwnerRead {
    network: NetworkId,
    address: Felt,
    classes: Vec<OwnerClass>,
    own_class: Felt,
    phase: Phase,
    attempt: u32,
    next_id: u64,
    pending: Option<u64>,
}

impl OwnerRead {
    /// Starts a read of `address` on `network`. `classes` is the table the reader serves;
    /// `own_class` the caller's own account class, answered `BrambleAccount`.
    pub fn new(
        network: NetworkId,
        address: Felt,
        classes: Vec<OwnerClass>,
        own_class: Felt,
    ) -> Self {
        Self {
            network,
            address,
            classes,
            own_class,
            phase: Phase::ChainId,
            attempt: 0,
            next_id: 1,
            pending: None,
        }
    }

    fn call(&self, block: &str, selector: &str) -> (&'static str, Value) {
        (
            "starknet_call",
            json!({
                "block_id": { "block_hash": block },
                "request": {
                    "calldata": [],
                    "contract_address": felt::canonical(&self.address),
                    "entry_point_selector": selector,
                },
            }),
        )
    }

    fn body(&self) -> Option<(&'static str, Value)> {
        Some(match &self.phase {
            Phase::ChainId => ("starknet_chainId", json!([])),
            Phase::Block => ("starknet_blockHashAndNumber", json!([])),
            Phase::Class(block) => (
                "starknet_getClassHashAt",
                json!({
                    "block_id": { "block_hash": block },
                    "contract_address": felt::canonical(&self.address),
                }),
            ),
            Phase::OwnerType(block, _) => self.call(block, GET_OWNER_TYPE),
            Phase::Owner(block, _) => self.call(block, GET_OWNER),
            Phase::Signers(block, _) => self.call(block, GET_SIGNERS),
            Phase::Done(_) => return None,
        })
    }

    /// The next request to send, or `None` once the reading is decided. Optional: a failed POST
    /// answers an empty body, which is unreadable.
    pub fn next_request(&mut self) -> Option<Request> {
        let (method, params) = self.body()?;
        let id = *self.pending.get_or_insert_with(|| {
            let id = self.next_id;
            self.next_id += 1;
            id
        });
        Some(Request::optional(
            id,
            envelope(id, method, params),
            MAX_RESPONSE_BYTES,
        ))
    }

    /// The first id this read has not used, for requests the caller sends the same source after it.
    pub fn next_id(&self) -> u64 {
        self.next_id
    }

    /// Judges the reply to the pending request; an empty body (the host's failed POST) is
    /// unreadable. A body for another id is refused and changes nothing.
    pub fn accept_response(&mut self, id: u64, body: &str) -> Result<(), Error> {
        if self.pending != Some(id) {
            return Err(Error::rpc("response does not answer this request"));
        }
        self.pending = None;
        self.phase = self.advance(judge::answer(body, id));
        Ok(())
    }

    /// `Some(reading)` once decided, `Some(None)` when unreadable, `None` while reading.
    pub fn outcome(&self) -> Option<Option<&OwnerReading>> {
        match &self.phase {
            Phase::Done(reading) => Some(reading.as_ref()),
            _ => None,
        }
    }

    fn done(reading: OwnerReading) -> Phase {
        Phase::Done(Some(reading))
    }

    fn advance(&mut self, answer: Option<Answer>) -> Phase {
        let pinned = matches!(
            self.phase,
            Phase::Class(_) | Phase::OwnerType(..) | Phase::Owner(..) | Phase::Signers(..)
        );
        if pinned && judge::block_not_found(&answer) {
            self.attempt += 1;
            return if self.attempt < PINNED_READ_ATTEMPTS {
                Phase::Block
            } else {
                Phase::Done(None)
            };
        }
        match std::mem::replace(&mut self.phase, Phase::Done(None)) {
            Phase::ChainId => match judge::chain(answer, self.network) {
                ChainAnswer::Match => Phase::Block,
                _ => Phase::Done(None),
            },
            Phase::Block => match judge::accepted_block(answer) {
                Ok(block) => Phase::Class(felt::canonical(&block)),
                Err(_) => Phase::Done(None),
            },
            Phase::Class(block) => match judge::class_value(answer) {
                ClassValue::Undeployed => Self::done(OwnerReading::NotDeployed),
                ClassValue::Class(class) => self.read_for(block, class),
                ClassValue::NodeError | ClassValue::Unreadable => Phase::Done(None),
            },
            Phase::OwnerType(block, class) => match single(answer) {
                Some(owner_type) if owner_type == Felt::ZERO => Phase::Owner(block, class),
                Some(owner_type) => Self::done(OwnerReading::NonStarkOwner {
                    family: AccountFamily::Argent,
                    owner_type: Some(owner_type),
                }),
                None => Phase::Done(None),
            },
            Phase::Owner(_, class) => match single(answer).filter(|owner| *owner != Felt::ZERO) {
                Some(owner) => Self::done(OwnerReading::Owner {
                    family: AccountFamily::Argent,
                    class_hash: class,
                    owner,
                }),
                None => Phase::Done(None),
            },
            Phase::Signers(_, class) => {
                let signers = judge::call_felts(answer).ok();
                match signers.as_deref().and_then(braavos_signers) {
                    Some((Some(owner), _)) if owner != Felt::ZERO => {
                        Self::done(OwnerReading::Owner {
                            family: AccountFamily::Braavos,
                            class_hash: class,
                            owner,
                        })
                    }
                    Some((None, _)) => Self::done(OwnerReading::NonStarkOwner {
                        family: AccountFamily::Braavos,
                        owner_type: None,
                    }),
                    _ => Phase::Done(None),
                }
            }
            done @ Phase::Done(_) => done,
        }
    }

    // The family's reader for a listed class; any other class is a verdict.
    fn read_for(&self, block: String, class: Felt) -> Phase {
        match self.classes.iter().find(|entry| entry.class_hash == class) {
            None if class == self.own_class => Self::done(OwnerReading::BrambleAccount),
            None => Self::done(OwnerReading::UnsupportedClass),
            Some(entry) if entry.family == AccountFamily::Braavos => Phase::Signers(block, class),
            Some(entry) if entry.signer_array => Phase::OwnerType(block, class),
            Some(_) => Phase::Owner(block, class),
        }
    }
}

/// A one-felt view's value: exactly one felt, else unreadable.
fn single(answer: Option<Answer>) -> Option<Felt> {
    match judge::single_felt(answer) {
        judge::CallAnswer::Value(value) => value,
        _ => None,
    }
}

#[cfg(test)]
#[path = "owner_read_tests.rs"]
mod tests;
