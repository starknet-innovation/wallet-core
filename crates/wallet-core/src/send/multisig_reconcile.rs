//! What a multisig refresh learns from the chain's authority, as the extension's
//! `apps/extension/src/background/multisig/multisig-config-reconcile.ts`: the next stored
//! configuration from this wallet's own accepted signer changes (`reconcileArgentCurrentConfig`,
//! `matchingCandidateSuffix`), whether a configuration is the chain's
//! (`matchesArgentPublicConfig`), and which open intents a changed authority leaves stale
//! (`markChangedIntentsStale`). Pure over records: the wallet reads its stores, its activity log
//! and the authority read, and writes what these return.

use starknet_types_core::felt::Felt;

use crate::accounts::multisig::{signer_guid_hex, ArgentMultisigClass};
use crate::accounts::multisig_change::{next_public_config, parse_config_change, ConfigChange};
use crate::accounts::multisig_records::{PublicConfig, Record};
use crate::felt;
use crate::js::felt::same_felt;
use crate::send::multisig_intent::{ConfigSnapshot, IntentState, SigningIntent, StaleReason};

/// `matchesArgentPublicConfig`: the same threshold, and each stored key's GUID, in stored order,
/// equal to the chain's GUIDs in order. A key with no GUID never matches.
pub fn matches_chain(config: &PublicConfig, chain: &ConfigSnapshot) -> bool {
    config.threshold == chain.threshold
        && config.signer_public_keys.len() == chain.signer_guids.len()
        && config
            .signer_public_keys
            .iter()
            .zip(&chain.signer_guids)
            .all(|(key, guid)| signer_guid_hex(key).is_ok_and(|derived| derived == *guid))
}

/// What a reconcile found: the configuration to store and the intents it took, oldest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reconciled {
    pub next: PublicConfig,
    pub applied: Vec<String>,
}

struct Candidate<'a> {
    change: ConfigChange,
    intent: &'a SigningIntent,
    nonce: Felt,
}

/// `reconcileArgentCurrentConfig` without its stores. `current` is the record's stored
/// configuration (`currentConfig`, else its deployment's); `accepted` holds the hashes of the
/// record's activity rows on its network whose status is accepted.
///
/// The candidates are the record's single-call signer changes that are submitted or accepted,
/// were broadcast, and whose broadcast hash is accepted. Sorted by nonce, two sharing one leave
/// the record as it is. The next configuration is the shortest suffix of them (the newest first)
/// that leads from `current` to the chain's authority; a suffix that no longer applies to
/// `current` is skipped. `None` when `current` is already the chain's, or nothing leads there.
pub fn reconcile(
    record: &Record,
    current: &PublicConfig,
    chain: &ConfigSnapshot,
    intents: &[SigningIntent],
    accepted: &[String],
    class: &ArgentMultisigClass,
) -> Option<Reconciled> {
    if matches_chain(current, chain) {
        return None;
    }
    let mut candidates: Vec<Candidate<'_>> = intents
        .iter()
        .filter(|intent| {
            intent.account_id == record.id
                && matches!(intent.state, IntentState::Submitted | IntentState::Accepted)
                && intent
                    .broadcast_transaction_hash
                    .as_deref()
                    .is_some_and(|hash| accepted.iter().any(|row| same_felt(row, hash)))
        })
        .filter_map(|intent| {
            let [call] = intent.prepared.calls.as_slice() else {
                return None;
            };
            Some(Candidate {
                change: parse_config_change(&record.address, call, class).ok()?,
                intent,
                nonce: felt::parse(&intent.prepared.nonce)?,
            })
        })
        .collect();
    candidates.sort_by_key(|candidate| candidate.nonce);
    if candidates
        .windows(2)
        .any(|pair| pair[0].nonce == pair[1].nonce)
    {
        return None;
    }
    (0..candidates.len()).rev().find_map(|start| {
        let applied = &candidates[start..];
        let next = applied
            .iter()
            .try_fold(current.clone(), |next, candidate| {
                next_public_config(&next, &candidate.change, class).ok()
            })?;
        matches_chain(&next, chain).then(|| Reconciled {
            next,
            applied: applied.iter().map(|c| c.intent.id.clone()).collect(),
        })
    })
}

/// `markChangedIntentsStale` without its store: `account_id`'s collecting or ready intents whose
/// snapshot threshold or ordered GUIDs differ from `chain`, each marked stale for `Config`.
pub fn stale_on_config(
    intents: &[SigningIntent],
    account_id: &str,
    chain: &ConfigSnapshot,
) -> Vec<SigningIntent> {
    intents
        .iter()
        .filter(|intent| {
            intent.account_id == account_id
                && matches!(intent.state, IntentState::Collecting | IntentState::Ready)
                && (intent.config_snapshot.threshold != chain.threshold
                    || intent.config_snapshot.signer_guids != chain.signer_guids)
        })
        .map(|intent| intent.marked_stale(StaleReason::Config))
        .collect()
}

#[cfg(test)]
#[path = "multisig_reconcile_tests.rs"]
mod tests;
