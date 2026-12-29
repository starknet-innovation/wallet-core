//! A refresh's lookups of intents a co-signer may have sent. First the open ones, and stale ones
//! short of their threshold, whose nonce the account has spent (`resolveConsumedNonceIntents`,
//! Bramble #1227): the rule is `wallet_core::send::multisig_consumed::settle_consumed`. Then each
//! stale intent with every signature (`recoverStaleIntentsFor`, audit A20), so a version a
//! co-signer or a refusing endpoint sent anyway moves to submitted (journaled) and a rejected or
//! reverted one records its outcome: the rule is
//! `wallet_core::send::multisig_stale::recover_stale`, applied by `multisig_guard::apply`, as a
//! propose, sign or submit applies it. This module only feeds them a refresh's read.

use std::sync::Arc;

use wallet_core::accounts::multisig_records::Record;
use wallet_core::activity::store::parse_status;
use wallet_core::js::felt::same_felt;
use wallet_core::send::judge::TxStatus;
use wallet_core::send::multisig_consumed::{
    awaits_consumed_nonce, consumed, settle_consumed, Prior,
};
use wallet_core::send::multisig_intent::SigningIntent;
use wallet_core::send::multisig_stale::{
    fully_signed, needs_lookup, recover_stale, HashLookups, Resolution,
};
use wallet_core::Felt;

use crate::activity::with_log;
use crate::multisig_rpc::{IntentLookups, MultisigStateRead};
use crate::multisig_tx_ops::refused;
use crate::networks::NetworkId;
use crate::privacy::callsets::account_intent::submit::observe_held;
use crate::wallet::WalletCore;
use crate::{felt, multisig_intents, CoreError};

/// What a refresh's finished read found: when the host started it, the nonce, the lookups.
pub(crate) type Found = (u64, Felt, HashLookups);

/// Checks `read` before the refresh writes anything: a read made for another multisig, or for
/// an intent, is refused; an unfinished one (the node unreachable) finds nothing to recover.
pub(crate) fn refresh_lookups(
    record_id: &str,
    read: Option<&MultisigStateRead>,
) -> Result<Option<Found>, CoreError> {
    let Some(read) = read else {
        return Ok(None);
    };
    if read.intent().is_some() {
        return Err(refused("Argent multisig state read is not for a refresh"));
    }
    let Some((account_id, now_ms, nonce, lookups)) = read.refreshed() else {
        return Ok(None);
    };
    if account_id != record_id {
        return Err(refused(
            "Argent multisig state read is not for this multisig",
        ));
    }
    Ok(Some((now_ms, nonce, lookups)))
}

/// `priorStatus`: what `record`'s activity row for `intent`'s prepared hash says. An unreadable
/// log is set aside and reads empty; one that cannot be set aside either is `Unread`.
fn prior(dir: &std::path::Path, record: &Record, intent: &SigningIntent) -> Prior {
    let (rows, unread) = with_log(dir, |log| (log.list(&record.id), log.unread()));
    if unread {
        return Prior::Unread;
    }
    let status = rows
        .into_iter()
        .find(|row| same_felt(&row.hash, &intent.prepared.transaction_hash))
        .and_then(|row| parse_status(&row.status));
    match status {
        Some(TxStatus::Accepted) => Prior::Accepted,
        Some(TxStatus::Reverted) => Prior::Reverted,
        _ => Prior::Other,
    }
}

/// `resolveConsumedNonceIntents` over a refresh's read: each of `record`'s open intents, and
/// stale ones short of their threshold, whose nonce the account moved past is settled from what
/// the chain said about its prepared hash (`settle_consumed`), one at a time and best effort.
/// Runs before [`recover_on_refresh`], under the same locks; a proof-bearing hash journaled here
/// goes to the maturity store first, as `journalObservedSubmission`'s `journalPoolWrite`.
pub(crate) fn settle_consumed_on_refresh(
    wallet: &WalletCore,
    record: &Record,
    (now_ms, nonce, lookups): &Found,
) -> Result<(), CoreError> {
    let dir = wallet.data_dir();
    for intent in multisig_intents::load(dir)? {
        if intent.account_id != record.id || !consumed(&intent, nonce) {
            continue;
        }
        let seen = lookups.result(&intent.prepared.transaction_hash);
        let settled = settle_consumed(&intent, seen, || prior(dir, record, &intent));
        if settled.journal {
            let _ = observe_held(wallet, record, &intent);
            let hash = &intent.prepared.transaction_hash;
            crate::multisig_guard::journal(dir, &intent, record, hash, *now_ms);
        }
        if let Some(next) = settled.store {
            let _ = multisig_intents::upsert(dir, &next);
        }
    }
    Ok(())
}

/// Applies what a refresh's read `found` to `record`'s fully signed stale intents, as
/// `recoverStaleIntentsFor`: one at a time, each best effort, so a lookup that failed leaves its
/// intent stale and the refresh goes on. The caller holds the maturity file lock, then the
/// session: a proof-bearing version found on chain is journaled in the maturity store first, as
/// `journalPoolWrite`, a failure there never stopping the rest.
pub(crate) fn recover_on_refresh(
    wallet: &WalletCore,
    record: &Record,
    (now_ms, nonce, lookups): &Found,
) -> Result<(), CoreError> {
    let dir = wallet.data_dir();
    for intent in multisig_intents::load(dir)? {
        if intent.account_id != record.id || !needs_lookup(&intent) || !fully_signed(&intent) {
            continue;
        }
        let seen = lookups.result(&intent.prepared.transaction_hash);
        let recovered = recover_stale(&intent, seen, Some(nonce));
        if matches!(
            recovered.resolution,
            Resolution::Submitted | Resolution::Reverted
        ) {
            let _ = observe_held(wallet, record, &intent);
        }
        crate::multisig_guard::apply(dir, record, &intent, recovered, *now_ms);
    }
    Ok(())
}

#[uniffi::export]
impl WalletCore {
    /// The read a refresh of `multisig_id` takes beside its authority read
    /// (`refresh_multisig`'s `stale`): the multisig's authority and nonce, then the status of
    /// the prepared hash of each open intent, and stale one short of its threshold, whose nonce
    /// the account has moved past, and of each stale intent with every signature. `now_ms` is
    /// the host's wall clock: a version found on chain is filed in activity at that time. No
    /// sign or submit takes it.
    pub fn multisig_refresh_read(
        &self,
        multisig_id: String,
        now_ms: u64,
    ) -> Result<Arc<MultisigStateRead>, CoreError> {
        self.require_unlocked()?;
        let record = self.multisig_record(&multisig_id)?;
        let network = NetworkId::from_catalog_id(&record.network_id)
            .ok_or_else(|| refused("Argent multisig not found"))?;
        // In id order, as the extension's registry lists them.
        let mut intents = multisig_intents::load(self.data_dir())?;
        intents.sort_by(|a, b| a.id.cmp(&b.id));
        let ours = || {
            intents
                .iter()
                .filter(|intent| intent.account_id == record.id)
        };
        let stale = ours()
            .filter(|intent| needs_lookup(intent) && fully_signed(intent))
            .filter_map(|intent| felt::parse(&intent.prepared.transaction_hash))
            .collect();
        let consumed = ours()
            .filter(|intent| awaits_consumed_nonce(intent))
            .filter_map(|intent| {
                let hash = felt::parse(&intent.prepared.transaction_hash)?;
                Some((intent.prepared.nonce.clone(), hash))
            })
            .collect();
        let lookups = IntentLookups {
            intent_id: record.id.clone(),
            now_ms,
            prepared_nonce: None,
            own: None,
            stale,
            consumed,
            lookups: None,
        };
        MultisigStateRead::for_intent(network, &record.address, lookups)
    }
}
