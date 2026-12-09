//! What became of outside executions signed for relay: the extension's `relay-status.ts`. The
//! account's SNIP-9 view `is_valid_outside_execution_nonce(nonce)` answers false once an outside
//! execution with that nonce has run, so a used nonce proves the message can no longer run (not
//! that this message ran: the site chose the nonce). An unused nonce at a block whose timestamp
//! passed the deadline proves it can no longer run either.
//!
//! Nothing else is inferred: a failed, unexpected or missing answer leaves a record as it was, and
//! is stamped as read so it is not retried on every repaint. One refresh reads at most
//! [`MAX_RELAY_READS_PER_REFRESH`] due records (never read first, then the least recently read),
//! none read in the last [`RELAY_RECHECK_MS`], and the latest block once, only when some record's
//! deadline may have passed by the local clock. Sans-IO: the host posts each batch of requests
//! and hands back the replies.

use serde_json::Value;

use super::relay_signatures::{RelaySignature, RelayStatus};
use crate::accounts::advisory::block_request;
use crate::js::felt::canonical_felt;
use crate::rpc::{Request, Response, MAX_RESPONSE_BYTES};
use crate::send::judge::{self, Answer};
use crate::send::rpc_bodies;
use crate::{felt, kms, Felt};

/// `MAX_RELAY_READS_PER_REFRESH`: most records read from chain in one refresh.
pub const MAX_RELAY_READS_PER_REFRESH: usize = 4;
/// `RELAY_RECHECK_MS`: a record is read again no sooner than this after its last attempt.
pub const RELAY_RECHECK_MS: u64 = 60_000;

const NONCE_VIEW: &str = "is_valid_outside_execution_nonce";
const BLOCK_ID: u64 = 1;

/// The latest block's number and timestamp: one clock for every record in a refresh.
#[derive(Debug, Clone, Copy)]
struct ChainClock {
    number: u64,
    timestamp: u64,
}

enum Phase {
    Clock,
    Nonces(Option<ChainClock>),
    Done,
}

/// One refresh's reads over a scope's records (`refreshRelaySignatures`).
pub struct RelayStatusRead {
    address: Felt,
    batch: Vec<RelaySignature>,
    phase: Phase,
    statuses: Vec<RelayStatus>,
}

// `due`: still signed, checkable, and never read, read in the future, or read a minute ago.
fn due(row: &RelaySignature, now_ms: u64) -> bool {
    row.status == RelayStatus::Signed
        && row.checkable
        && row
            .checked_at
            .is_none_or(|at| at > now_ms || now_ms - at >= RELAY_RECHECK_MS)
}

// `nonceUnused`: a Cairo bool, exactly one felt, `0x1` unused and `0x0` used.
fn nonce_unused(answer: Option<Answer>) -> Option<bool> {
    let Some(Answer::Result(Value::Array(values))) = answer else {
        return None;
    };
    let [Value::String(text)] = values.as_slice() else {
        return None;
    };
    match canonical_felt(text)?.as_str() {
        "0x1" => Some(true),
        "0x0" => Some(false),
        _ => None,
    }
}

// `readChainClock`: a numeric block number and timestamp, else no clock.
fn chain_clock(answer: Option<Answer>) -> Option<ChainClock> {
    let Some(Answer::Result(block)) = answer else {
        return None;
    };
    Some(ChainClock {
        number: block.get("block_number")?.as_u64()?,
        timestamp: block.get("timestamp")?.as_u64()?,
    })
}

impl RelayStatusRead {
    /// The reads for `rows` (one scope's records) of the account at `address`, at `now_ms` (the
    /// host's wall clock); `None` when no record is due, and nothing is written.
    pub fn new(rows: &[RelaySignature], address: &Felt, now_ms: u64) -> Option<Self> {
        let mut batch: Vec<RelaySignature> = rows
            .iter()
            .filter(|row| due(row, now_ms))
            .cloned()
            .collect();
        // Never read first (`None` sorts first), then the oldest read; stable for ties.
        batch.sort_by_key(|row| row.checked_at);
        batch.truncate(MAX_RELAY_READS_PER_REFRESH);
        if batch.is_empty() {
            return None;
        }
        let now_s = now_ms / 1000;
        let past_deadline = batch
            .iter()
            .any(|row| row.execute_before.is_some_and(|before| now_s >= before));
        let statuses = vec![RelayStatus::Signed; batch.len()];
        Some(Self {
            address: *address,
            batch,
            phase: if past_deadline {
                Phase::Clock
            } else {
                Phase::Nonces(None)
            },
            statuses,
        })
    }

    // A record that can expire is read at the clock's block, so the nonce and the timestamp
    // describe the same chain state.
    fn expiring(row: &RelaySignature, clock: Option<ChainClock>) -> Option<u64> {
        let clock = clock?;
        (clock.timestamp >= row.execute_before?).then_some(clock.number)
    }

    /// The requests to post now, each optional (a failed POST is answered with an empty body):
    /// the latest block, then one nonce read per record. Empty once done.
    pub fn requests(&self) -> Vec<Request> {
        match self.phase {
            Phase::Clock => vec![block_request(BLOCK_ID)],
            Phase::Nonces(clock) => {
                let selector = kms::selector(NONCE_VIEW);
                self.batch
                    .iter()
                    .zip(1u64..)
                    .filter_map(|(row, id)| {
                        let nonce = felt::parse(&row.nonce)?;
                        let body = match Self::expiring(row, clock) {
                            Some(number) => rpc_bodies::call_at_number(
                                id,
                                &self.address,
                                &selector,
                                &[nonce],
                                number,
                            ),
                            None => rpc_bodies::call(id, &self.address, &selector, &[nonce]),
                        };
                        Some(Request::optional(id, body, MAX_RESPONSE_BYTES))
                    })
                    .collect()
            }
            Phase::Done => Vec::new(),
        }
    }

    /// Takes the replies to the last `requests`. A failed POST of the block read ends the
    /// refresh with nothing read, as the extension's endpoint cooldown does; any other unusable
    /// block reply only leaves expiry undecided.
    pub fn accept(&mut self, responses: &[Response]) {
        let reply = |id: u64| responses.iter().find(|reply| reply.id == id);
        self.phase = match self.phase {
            Phase::Clock => match reply(BLOCK_ID) {
                Some(reply) if !reply.body.is_empty() => {
                    let answer = judge::answer_within(&reply.body, BLOCK_ID, BLOCK_BYTES);
                    Phase::Nonces(chain_clock(answer))
                }
                _ => Phase::Done,
            },
            Phase::Nonces(clock) => {
                for ((row, status), id) in self.batch.iter().zip(&mut self.statuses).zip(1u64..) {
                    let answer = reply(id).and_then(|reply| judge::answer(&reply.body, id));
                    *status = match nonce_unused(answer) {
                        Some(false) => RelayStatus::NonceUsed,
                        Some(true) if Self::expiring(row, clock).is_some() => RelayStatus::Expired,
                        _ => RelayStatus::Signed,
                    };
                }
                Phase::Done
            }
            Phase::Done => Phase::Done,
        };
    }

    /// Whether every read is in.
    pub fn is_done(&self) -> bool {
        matches!(self.phase, Phase::Done)
    }

    /// Each read record's status by message hash, for `update_statuses`: a record whose read
    /// failed or was never made reads `signed`, so it is stamped as checked.
    pub fn reads(&self) -> Vec<(String, RelayStatus)> {
        self.batch
            .iter()
            .zip(&self.statuses)
            .map(|(row, status)| (row.message_hash.clone(), *status))
            .collect()
    }
}

const BLOCK_BYTES: usize = crate::accounts::advisory::BLOCK_RESPONSE_BYTES;

#[cfg(test)]
#[path = "relay_status_tests.rs"]
mod tests;
