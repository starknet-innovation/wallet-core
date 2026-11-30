//! A reported relay hash can settle only with a matching pool invocation and storage evidence.
//! Unsupported trace methods, reverted writes and uncorrelated hashes fall back to finalized slots.

use super::super::proof_relay_slots::call_hash;
use super::{
    chain_felt, felt, Answer, Felt, Phase, Resolution, ResolveRead, ResolveStep, Resolver,
    MAX_SAFE_INTEGER,
};

use serde_json::Value;

pub(super) struct Evidence<'a> {
    pub hash: Felt,
    pub call_hash: Felt,
    pub attempt: Felt,
    pub slots: &'a [Felt],
}

impl Resolver {
    pub(super) fn on_relay_hash_reply(
        &mut self,
        evidence: Evidence<'_>,
        phase: Phase,
        answer: Option<Answer>,
    ) -> ResolveStep {
        match phase {
            Phase::RelayTrace => {
                if matching_call(answer, self.pool, evidence.call_hash) {
                    return self.read(
                        Phase::RelayReceipt,
                        ResolveRead::RelayReceipt(evidence.hash),
                    );
                }
            }
            Phase::RelayReceipt => {
                if let (Some((block, block_hash)), Some(key)) =
                    (receipt(answer, evidence.hash), evidence.slots.first())
                {
                    return self.read(
                        Phase::RelayReceiptSlot { block },
                        ResolveRead::StorageAt {
                            contract: self.pool,
                            key: *key,
                            block_hash,
                        },
                    );
                }
            }
            Phase::RelayReceiptSlot { block } => {
                if chain_felt(answer).is_some_and(|value| value != Felt::ZERO) {
                    return Self::done(Resolution::RelayAttemptFloor {
                        attempt: evidence.attempt,
                        block,
                    });
                }
            }
            phase => return self.on_relay_reply(evidence.slots, phase, answer),
        }
        self.read(Phase::Ceiling, ResolveRead::BlockNumber)
    }
}

fn matching_call(answer: Option<Answer>, pool: Felt, expected: Felt) -> bool {
    let Some(Answer::Result(trace)) = answer else {
        return false;
    };
    if trace.get("type").and_then(Value::as_str) != Some("INVOKE") {
        return false;
    }
    let Some(execute) = trace.get("execute_invocation") else {
        return false;
    };
    let mut pending = vec![execute];
    while let Some(invocation) = pending.pop() {
        if invocation.get("revert_reason").is_some() {
            continue;
        }
        if invocation.get("contract_address").and_then(read_felt) == Some(pool)
            && matches_commitment(invocation, pool, expected)
        {
            return true;
        }
        if let Some(children) = invocation.get("calls").and_then(Value::as_array) {
            pending.extend(children);
        }
    }
    false
}

fn matches_commitment(invocation: &Value, pool: Felt, expected: Felt) -> bool {
    let Some(selector) = invocation.get("entry_point_selector").and_then(read_felt) else {
        return false;
    };
    let Some(calldata) = invocation
        .get("calldata")
        .and_then(Value::as_array)
        .and_then(|entries| entries.iter().map(read_felt).collect::<Option<Vec<_>>>())
    else {
        return false;
    };
    call_hash(pool, selector, &calldata) == expected
}

fn receipt(answer: Option<Answer>, hash: Felt) -> Option<(u64, String)> {
    let Answer::Result(receipt) = answer? else {
        return None;
    };
    if receipt.get("transaction_hash").and_then(read_felt) != Some(hash)
        || receipt.get("execution_status")?.as_str()? != "SUCCEEDED"
        || !matches!(
            receipt.get("finality_status")?.as_str()?,
            "ACCEPTED_ON_L1" | "ACCEPTED_ON_L2"
        )
    {
        return None;
    }
    let block = receipt
        .get("block_number")?
        .as_u64()
        .filter(|block| *block <= MAX_SAFE_INTEGER)?;
    let block_hash = felt::parse_non_zero(receipt.get("block_hash")?.as_str()?)?;
    Some((block, felt::canonical(&block_hash)))
}

fn read_felt(value: &Value) -> Option<Felt> {
    felt::parse(value.as_str()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::testing::Memory;
    use crate::send::maturity::{Claim, MaturityRecord};
    use crate::send::maturity_resolve::settle;
    use crate::send::maturity_store::{tests::scope, MaturityStore};
    use serde_json::json;

    fn claim(attempt: Felt, call_hash: Felt) -> Claim {
        Claim::Relay {
            attempt,
            call_hash,
            slots: vec![Felt::ONE],
            transaction_hash: Some(Felt::TWO),
        }
    }

    #[test]
    fn a_hash_needs_the_exact_pool_invocation_receipt_and_storage() {
        let scope = scope();
        let selector = crate::selector("apply_actions");
        let expected = call_hash(scope.pool, selector, &[Felt::ONE]);
        let mut resolver = Resolver::new(&scope, claim(Felt::THREE, expected), false, 10);
        assert_eq!(
            resolver.start(),
            ResolveStep::Read(ResolveRead::RelayTrace(Felt::TWO))
        );
        let trace = |calldata| {
            Some(Answer::Result(json!({
                "type": "INVOKE", "execute_invocation": {
                    "calls": [{
                        "contract_address": felt::canonical(&scope.pool),
                        "entry_point_selector": felt::canonical(&selector),
                        "calldata": [calldata]
                    }]
                }
            })))
        };
        assert_eq!(
            resolver.on_reply(trace("0x2")),
            ResolveStep::Read(ResolveRead::BlockNumber)
        );
        assert_eq!(
            resolver.start(),
            ResolveStep::Read(ResolveRead::RelayTrace(Felt::TWO))
        );
        assert_eq!(
            resolver.on_reply(trace("0x1")),
            ResolveStep::Read(ResolveRead::RelayReceipt(Felt::TWO)),
        );
        let receipt = Some(Answer::Result(json!({
            "transaction_hash": "0x2", "execution_status": "SUCCEEDED",
            "finality_status": "ACCEPTED_ON_L2", "block_number": 100, "block_hash": "0xb",
        })));
        assert_eq!(
            resolver.on_reply(receipt),
            ResolveStep::Read(ResolveRead::StorageAt {
                contract: scope.pool,
                key: Felt::ONE,
                block_hash: "0xb".into(),
            }),
        );
        assert_eq!(
            resolver.on_reply(Some(Answer::Result(json!("0x1")))),
            ResolveStep::Done(Resolution::RelayAttemptFloor {
                attempt: Felt::THREE,
                block: 100
            }),
        );
    }

    #[test]
    fn an_old_attempt_cannot_settle_a_new_attempt_with_identical_slots() {
        let scope = scope();
        let storage = Memory::default();
        let store = MaturityStore::new(&storage);
        let current = MaturityRecord::Submitting(claim(Felt::TWO, Felt::THREE));
        store.write(&scope, Some(&current)).unwrap();
        assert!(settle(
            &store,
            &scope,
            Resolution::RelayAttemptFloor {
                attempt: Felt::ONE,
                block: 100
            }
        )
        .is_err());
        assert_eq!(store.read(&scope).unwrap(), Some(current));
    }
}
