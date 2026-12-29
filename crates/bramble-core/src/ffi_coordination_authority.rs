//! Authority and signed-hash reads for private coordination packages.

use std::sync::Arc;
use wallet_core::accounts::multisig_records::Authority;
use wallet_core::send::multisig_intent::{IntentPackage, SigningIntent};
use wallet_core::Felt;

use super::{Package, Triage};
use crate::clock::ClockReading;
use crate::coordination::is_saved_signer;
use crate::multisig_rpc::{IntentLookups, MultisigStateRead};
use crate::multisig_store::Record;
use crate::nostr::{self, NostrApplicationData};
use crate::privacy::multisig_key::AUTHORITY_MAX_AGE_MS;
use crate::{contacts, multisig_constants, CoreError, NetworkId, WalletCore};

/// `trustedSharedIntent`: a valid package for this record from a saved contact on its network
/// whose Stark key is in the package's frozen signer set; whether that set is the chain's is the
/// import's check. Then, unlike the extension (audit L17), when the record stores an authority
/// (`multisig_store::authority`) the sender must be a saved signer of that one too, so a contact
/// that names itself in its own package's snapshot never drives a chain read. Such a package is
/// retried by a later sync, not settled: the stored configuration may trail the chain's after a
/// signer change, and a refresh brings it level. A record with no stored authority keeps the
/// extension's gate alone.
pub(super) fn triage_intent(
    opened: &NostrApplicationData,
    saved: &[contacts::Entry],
    record: &Record,
    stored: Option<&Authority>,
) -> Triage {
    let sender = opened.sender_public_key.as_str();
    let signer = |guids: &[String]| is_saved_signer(saved, sender, &record.network_id, guids);
    let package = (opened.identifier == multisig_constants::get().coordination.identifier
        && nostr::is_public_key(sender))
    .then(|| {
        IntentPackage::parse(
            &opened.content,
            multisig_constants::argent_multisig_class(),
            multisig_constants::get().limits.summary_length,
        )
    })
    .flatten()
    .filter(|package| {
        let intent = &package.intent;
        intent.account_id == record.id && signer(&intent.config_snapshot.signer_guids)
    });
    match package {
        None => Triage::Settled { is_final: true },
        Some(_) if stored.is_some_and(|stored| !signer(&stored.signer_guids)) => {
            Triage::Settled { is_final: false }
        }
        Some(package) => Triage::Import(Package::Intent(Box::new(package))),
    }
}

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
            consumed: Vec::new(),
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
