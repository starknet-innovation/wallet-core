//! Historical public-state readiness at a candidate proving block: the extension's
//! `official-sdk-readiness.ts` and `historicalReadiness`. The prover reads state at the proof's
//! block, so a freshly deployed account or a recently funded balance must already be visible
//! there. Every failed or malformed read is "not ready", never a refusal: the maturity wait polls
//! again, as the extension's does.

use serde_json::Value;

use super::proof::ReviewedAction;
use crate::js::felt::uint256_felts;
use crate::js::json::JsValue;
use crate::send::judge::Answer;
use crate::send::rpc_bodies;
use crate::send::u256::U256;
use crate::{kms, Felt};

/// Historical state that must be indexed before proving can start (`HistoricalState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoricalState {
    /// The account contract exists at the block (`isHistoricalAccountReady`).
    Registration,
    /// Every deposited amount is in the account's balance at the block
    /// (`areHistoricalDepositsReady`).
    Deposits,
    /// Both: a first shield registers and deposits at one proof base.
    FirstShield,
}

impl HistoricalState {
    /// What a proof of `actions` waits for when its flow names nothing: `Deposits` when it
    /// deposits (`prepareOnce`'s default).
    pub fn for_actions(
        named: Option<HistoricalState>,
        actions: &[ReviewedAction],
    ) -> Option<HistoricalState> {
        named.or_else(|| {
            actions
                .iter()
                .any(|action| matches!(action, ReviewedAction::Deposit { .. }))
                .then_some(HistoricalState::Deposits)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Read {
    ClassHash,
    Balance { token: Felt, required: U256 },
}

/// One candidate block's readiness reads, asked one at a time in the extension's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Readiness {
    account: Felt,
    block: u64,
    reads: Vec<Read>,
    next: usize,
}

impl Readiness {
    /// The reads `state` needs at `block`; `None` when a deposit sum cannot be held in a u256
    /// (the extension's sum would never be covered: never ready).
    pub(super) fn new(
        state: HistoricalState,
        account: Felt,
        actions: &[ReviewedAction],
        block: u64,
    ) -> Option<Self> {
        let mut reads = Vec::new();
        if matches!(
            state,
            HistoricalState::Registration | HistoricalState::FirstShield
        ) {
            reads.push(Read::ClassHash);
        }
        if matches!(
            state,
            HistoricalState::Deposits | HistoricalState::FirstShield
        ) {
            // `depositRequirements`: summed per token, in first-seen order (a JavaScript `Map`).
            let mut sums: Vec<(Felt, U256)> = Vec::new();
            for action in actions {
                let ReviewedAction::Deposit { token, amount, .. } = action else {
                    continue;
                };
                let amount = u256_of(amount);
                match sums.iter_mut().find(|(seen, _)| seen == token) {
                    Some((_, sum)) => *sum = sum.checked_add(amount)?,
                    None => sums.push((*token, amount)),
                }
            }
            reads.extend(
                sums.into_iter()
                    .map(|(token, required)| Read::Balance { token, required }),
            );
        }
        Some(Self {
            account,
            block,
            reads,
            next: 0,
        })
    }

    /// The next read's JSON-RPC body under `id`, or `None` once every read passed: ready.
    pub(super) fn next_body(&self, id: u64) -> Option<String> {
        Some(match self.reads.get(self.next)? {
            Read::ClassHash => rpc_bodies::class_hash_at_number(id, &self.account, self.block),
            Read::Balance { token, .. } => rpc_bodies::call_at_number(
                id,
                token,
                &kms::selector("balanceOf"),
                &[self.account],
                self.block,
            ),
        })
    }

    /// Judges the last read's answer: `true` to go on, `false` when the block is not ready.
    pub(super) fn passed(&mut self, answer: Option<Answer>) -> bool {
        let passed = match (self.reads.get(self.next), answer) {
            // `getClassHashAt` resolved: whatever it answered, the class is visible.
            (Some(Read::ClassHash), Some(Answer::Result(_))) => true,
            (Some(Read::Balance { required, .. }), Some(Answer::Result(Value::Array(items)))) => {
                decode_uint256(&items).is_some_and(|held| held >= *required)
            }
            _ => false,
        };
        self.next += 1;
        passed
    }
}

/// `decodeUint256Response`: exactly two limbs, each a felt below 2^128.
pub fn decode_uint256(items: &[Value]) -> Option<U256> {
    let [low, high] = items else {
        return None;
    };
    let limb = |value: &Value| value.as_str().map(|text| JsValue::String(text.to_owned()));
    let (low, high) = uint256_felts(limb(low).as_ref(), limb(high).as_ref())?;
    Some(U256 { high, low })
}

fn u256_of(value: &Felt) -> U256 {
    let bytes = value.to_bytes_be();
    let (mut high, mut low) = ([0u8; 16], [0u8; 16]);
    high.copy_from_slice(&bytes[..16]);
    low.copy_from_slice(&bytes[16..]);
    U256 {
        high: u128::from_be_bytes(high),
        low: u128::from_be_bytes(low),
    }
}
