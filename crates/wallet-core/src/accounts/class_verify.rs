//! Whether the contract at an account's address runs the class the wallet advertises for it (the
//! extension's `verifyAccountClassHash`, `packages/platform/starknet/src/transactions/
//! class-hash-verify.ts`, shown on the receive screen as a security alert on a mismatch).
//!
//! One `starknet_getClassHashAt` at `latest`. Fails closed: only an exact felt match (`sameFelt`,
//! so spelling and leading zeros do not matter) is `Verified`. A different non-zero class is
//! `Mismatch`, a zero class or a contract-not-found error (JSON-RPC 20, or a message naming it)
//! `Undeployed`. Any other JSON-RPC error with a numeric code fails the read, never a benign
//! verdict. An account upgraded in place reads as `Mismatch`, as it does in the extension: the
//! record keeps the class it was created with.
//!
//! Failover is `withRpcFallback`'s: a transport-class reply (`portfolio::wire::classify`) or an
//! answer that is not a felt (`asFelt`) is `ScanStep::Transport`, and the host replays the read on
//! the next endpoint (`restart`). With none left, `finish` is `Unreachable`, or `Undeployed` when
//! the last endpoint's codeless error named a missing contract (the extension's
//! `isContractNotFoundError` reads the last error's message before `isTransportRpcError`).

use crate::history::events::ScanStep;
use crate::js::felt::{as_felt, same_felt};
use crate::portfolio::wire::{classify, rpc_request, Reply, RpcReply, RpcRequest, RPC_BODY_LIMIT};
use crate::send::{judge, rpc_bodies};
use crate::{felt, Error, Felt};

/// The extension's `ClassHashVerification`. Both hashes are text: the expected one as the record
/// spells it, the on-chain one as the node answered it (a string `BigInt` reads).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassVerification {
    Verified {
        on_chain_class_hash: String,
    },
    /// A contract is deployed but runs another class: a security signal to surface prominently.
    Mismatch {
        expected_class_hash: String,
        on_chain_class_hash: String,
    },
    Undeployed,
    /// Every endpoint failed in transport or answered something that is not a felt.
    Unreachable,
}

#[derive(Debug, Clone)]
enum State {
    Ready,
    Awaiting(u64),
    /// This endpoint failed; `not_found` when its codeless error named a missing contract.
    Transport {
        not_found: bool,
    },
    /// The verdict, or `None` when the node refused the read.
    Done(Option<ClassVerification>),
}

/// One account's class check. A wallet that shares one across threads wraps it in its own lock.
#[derive(Debug)]
pub struct ClassVerifyRead {
    address: Felt,
    expected: String,
    state: State,
    next_id: u64,
    first_id: u64,
}

impl ClassVerifyRead {
    /// Checks that `address` runs `expected_class_hash`. Both must be non-zero felts in the
    /// strict grammar (`isNonZeroStarkFieldElement`), refused before any read.
    pub fn new(address: &str, expected_class_hash: &str) -> Result<Self, Error> {
        let address = felt::parse_non_zero(address)
            .ok_or_else(|| Error::invalid("Invalid account address"))?;
        if felt::parse_non_zero(expected_class_hash).is_none() {
            return Err(Error::invalid("Invalid account class hash"));
        }
        Ok(Self {
            address,
            expected: expected_class_hash.to_owned(),
            state: State::Ready,
            next_id: 1,
            first_id: 1,
        })
    }

    /// Discards the attempt so the read replays on another endpoint.
    pub fn restart(&mut self) {
        self.state = State::Ready;
        self.first_id = self.next_id;
    }

    /// The call to send now (at most one); empty while waiting, after a failure, or when done.
    pub fn next_calls(&mut self) -> Vec<RpcRequest> {
        if !matches!(self.state, State::Ready) {
            return Vec::new();
        }
        let id = self.next_id;
        self.next_id += 1;
        self.state = State::Awaiting(id);
        vec![rpc_request(
            id,
            rpc_bodies::class_hash_at(id, &self.address),
        )]
    }

    /// Judges one reply, ignoring replies from an earlier attempt or when nothing is awaited.
    pub fn accept(&mut self, reply: RpcReply) -> ScanStep {
        let State::Awaiting(id) = self.state else {
            return ScanStep::Continue;
        };
        if (1..self.first_id).contains(&reply.id) {
            return ScanStep::Continue;
        }
        let not_found = || {
            reply.body.as_deref().is_some_and(|body| {
                judge::contract_not_found(&judge::answer_within(body, id, RPC_BODY_LIMIT as usize))
            })
        };
        self.state = match classify(&reply, id) {
            Reply::Transport => State::Transport {
                not_found: not_found(),
            },
            Reply::Semantic if not_found() => State::Done(Some(ClassVerification::Undeployed)),
            Reply::Semantic => State::Done(None),
            Reply::Result(value) => match (as_felt(Some(&value)), value.as_str()) {
                // A healthy node answers a felt: anything else fails over, so a verdict always
                // carries a genuine felt.
                (None, _) | (_, None) => State::Transport { not_found: false },
                (Some(class), _) if class.magnitude.is_zero() => {
                    State::Done(Some(ClassVerification::Undeployed))
                }
                (Some(_), Some(text)) if same_felt(text, &self.expected) => {
                    State::Done(Some(ClassVerification::Verified {
                        on_chain_class_hash: text.to_owned(),
                    }))
                }
                (Some(_), Some(text)) => State::Done(Some(ClassVerification::Mismatch {
                    expected_class_hash: self.expected.clone(),
                    on_chain_class_hash: text.to_owned(),
                })),
            },
        };
        match self.state {
            State::Transport { .. } => ScanStep::Transport,
            _ => ScanStep::Continue,
        }
    }

    /// The verdict. An unfinished read, or one whose every endpoint failed, is `Unreachable`
    /// (never `Verified`); a node's refusal is an error, with fixed text.
    pub fn finish(&self) -> Result<ClassVerification, Error> {
        match &self.state {
            State::Done(Some(verdict)) => Ok(verdict.clone()),
            State::Done(None) => Err(Error::rpc("class hash verification failed")),
            State::Transport { not_found: true } => Ok(ClassVerification::Undeployed),
            State::Ready | State::Awaiting(_) | State::Transport { .. } => {
                Ok(ClassVerification::Unreachable)
            }
        }
    }
}

#[cfg(test)]
#[path = "class_verify_tests.rs"]
mod tests;
