//! Bind the STRK20 pool message to the virtual OS output carried in SNIP-36 proof facts.
//! The layout is shared by the sequencer and the pool's Cairo `validate_proof`. The sequencer
//! verifies the proof bytes against those facts when the transaction is submitted.

use crate::{poseidon_hash_many, Felt};

// The supported facts layouts share the same pool message format. The node applies its own
// protocol-version rules when it verifies the proof.
const PROOF0: Felt = Felt::from_hex_unchecked("0x50524f4f4630");
const PROOF1: Felt = Felt::from_hex_unchecked("0x50524f4f4631");
const PROOF2: Felt = Felt::from_hex_unchecked("0x50524f4f4632");
const VIRTUAL_SNOS: Felt = Felt::from_hex_unchecked("0x5649525455414c5f534e4f53");
const VIRTUAL_SNOS0: Felt = Felt::from_hex_unchecked("0x5649525455414c5f534e4f5330");

pub(super) fn base_block(facts: &[Felt]) -> Option<u64> {
    let [version, variant, _, output_version, block, _, _, message_count, _] = facts else {
        return None;
    };
    ([PROOF0, PROOF1, PROOF2].contains(version)
        && *variant == VIRTUAL_SNOS
        && *output_version == VIRTUAL_SNOS0
        && *message_count == Felt::ONE)
        .then(|| u64::try_from(*block).ok())
        .flatten()
}

pub(super) fn binds_pool_message(
    facts: &[Felt],
    proving_block: u64,
    pool: Felt,
    payload: &[Felt],
) -> bool {
    if base_block(facts) != Some(proving_block) {
        return false;
    }
    let Some(message_hash) = facts.last() else {
        return false;
    };
    // Cairo serializes the destination (zero) and the payload span, which starts with the
    // pool's class hash. The screening attestation is appended to the call separately.
    let Ok(len) = u64::try_from(payload.len()) else {
        return false;
    };
    let commitment = [pool, Felt::ZERO, Felt::from(len)]
        .into_iter()
        .chain(payload.iter().copied());
    *message_hash == poseidon_hash_many(commitment)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_pinned_sdk_cairo_reference_message_hash() {
        // sdk/tests/fixtures/cairo-reference-data.json at b40bf109, proofFacts. The
        // vector uses placeholders for the proof version and program/block/config hashes.
        let pool = Felt::from(0xabcdeu64);
        let payload = [0x12345u64, 1, 0, 0x111, 2, 0x222, 0x333].map(Felt::from);
        let commitment = Felt::from_hex_unchecked(
            "0x6ecbe1e6bce2468d4f9241154bb6c545aed378aa89a661e18f9f8af9a3add9e",
        );
        let facts = [
            PROOF2,
            VIRTUAL_SNOS,
            Felt::ZERO,
            VIRTUAL_SNOS0,
            Felt::from(100u64),
            Felt::ZERO,
            Felt::ZERO,
            Felt::ONE,
            commitment,
        ];
        assert!(binds_pool_message(&facts, 100, pool, &payload));
        assert!(!binds_pool_message(&facts, 100, pool + Felt::ONE, &payload));
        assert!(!binds_pool_message(&facts, 101, pool, &payload));
        assert!(!binds_pool_message(&facts, 100, pool, &payload[1..]));
        assert!(!binds_pool_message(&facts[..8], 100, pool, &payload));
    }
}
