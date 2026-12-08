//! Authority and signed-hash reads for private coordination packages.

use std::sync::Arc;
use wallet_core::send::multisig_intent::SigningIntent;
use wallet_core::Felt;

use crate::clock::ClockReading;
use crate::multisig_rpc::{IntentLookups, MultisigStateRead};
use crate::privacy::multisig_key::AUTHORITY_MAX_AGE_MS;
use crate::{CoreError, NetworkId, WalletCore};

pub(super) fn needs_proof_observation(intent: &SigningIntent) -> bool {
    intent.prepared.proof_facts.is_some()
        && intent.signatures.len() == intent.config_snapshot.threshold as usize
}

pub(super) fn proof_observation_read(
    network: NetworkId,
    address: &str,
    intent: &SigningIntent,
    now: u64,
) -> Result<Arc<MultisigStateRead>, CoreError> {
    let hash = crate::felt::parse_canonical_non_zero(&intent.prepared.transaction_hash)
        .ok_or_else(|| super::sync_refused("invalid STRK20 intent hash"))?;
    MultisigStateRead::for_intent(
        network,
        address,
        IntentLookups {
            intent_id: intent.id.clone(),
            now_ms: now.saturating_mul(1000),
            prepared_nonce: Some(intent.prepared.nonce.clone()),
            own: Some(hash),
            stale: vec![hash],
            lookups: None,
        },
    )
}

pub(super) fn fresh_authority(
    wallet: &WalletCore,
    read: &MultisigStateRead,
    started: &ClockReading,
) -> Option<(u32, Vec<Felt>)> {
    let age = wallet
        .now()
        .elapsed_since(&started.boot_id, started.monotonic_ms)?;
    if age >= AUTHORITY_MAX_AGE_MS {
        return None;
    }
    read.finished()?.0.authority()
}
