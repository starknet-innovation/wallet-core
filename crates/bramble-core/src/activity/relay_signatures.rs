//! Messages signed for relay on mobile (`wallet_core::activity::relay_signatures`, the extension's
//! `relay-record.ts`): `relay-signatures.v1.json` beside the activity log, under its own lock,
//! deleted with the wallet. Public data only: what was signed, never a key or a signature.
//!
//! Two writers. A site's outside execution is recorded once its signature is made
//! ([`Approved::signed`], `recordRelaySignature`): best effort, so a storage failure never takes
//! back an approved signature. A gasless send's is required (`recordRequiredRelaySignature`): its
//! row must be stored before the execute is posted (`send::gasless_sign`).
//!
//! The row's time is the approval's (`approve_sign_typed_data`'s `now_ms`), where the extension
//! stamps the moment the write runs, a little later.

use std::fs;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use starknet_wallet_core::activity::relay_signatures::{
    RelayRevision, RelaySignatureInput, RelaySignatureLog, RelayUserFee,
};
use starknet_wallet_core::dapp::{outside_execution_terms, CheckedTypedData, Revision};
use starknet_wallet_core::js::json::JsValue;
use starknet_wallet_core::Felt;

use crate::dapp::DAPP_POLICY;
use crate::dapp_sign::{is_outside_execution, Approved};
use crate::dapp_sign_read::DappSignStep;
use crate::files::Directory;
use crate::{felt, NetworkId};

/// The log's file in the wallet directory (the extension's `bramble:relay-signatures` key).
pub(crate) const RELAY_FILE: &str = "relay-signatures.v1.json";

/// Serialises every read-modify-write of the file within the process.
static FILE_LOCK: Mutex<()> = Mutex::new(());

/// Runs `f` over the log in `dir` under the process-wide lock, the one way any code reaches it.
pub(crate) fn with_relay_log<T>(dir: &Path, f: impl FnOnce(&RelaySignatureLog<'_>) -> T) -> T {
    let _guard = FILE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let storage = Directory(dir);
    f(&RelaySignatureLog {
        storage: &storage,
        file: RELAY_FILE,
    })
}

/// Removes the log and a leftover write-then-rename temporary (wallet deletion).
pub(crate) fn remove(dir: &Path) {
    let _guard = FILE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let _ = fs::remove_file(dir.join(RELAY_FILE));
    let _ = fs::remove_file(dir.join(format!("{RELAY_FILE}.tmp")));
}

/// One signed message to record: who signed, what, for whom.
pub(crate) struct RelayRecord<'a> {
    pub(crate) account_id: &'a str,
    pub(crate) network: NetworkId,
    /// `CHECKABLE_FAMILIES`: Argent and OpenZeppelin, whose nonce view is known to answer.
    pub(crate) checkable: bool,
    pub(crate) message_hash: Felt,
    pub(crate) origin: &'a str,
    pub(crate) typed_data: &'a JsValue,
    pub(crate) user_fee: Option<RelayUserFee>,
}

/// `recordRelaySignature`'s write: whether the row is in the log afterwards. False for typed data
/// that is not a well-formed outside execution under the SNIP-9 domain, input the log drops, or
/// a storage failure.
pub(crate) fn record(dir: &Path, record: RelayRecord<'_>, now_ms: u64) -> bool {
    let Some(terms) = outside_execution_terms(record.typed_data) else {
        return false;
    };
    let input = RelaySignatureInput {
        account_id: record.account_id.to_owned(),
        call_count: terms.call_count,
        checkable: record.checkable,
        execute_before: terms.execute_before,
        message_hash: felt::canonical(&record.message_hash),
        network_id: record.network.catalog_id().to_owned(),
        nonce: felt::canonical(&terms.nonce),
        origin: record.origin.to_owned(),
        revision: match terms.revision {
            Revision::Zero => RelayRevision::V1,
            Revision::One => RelayRevision::V2,
        },
        user_fee: record.user_fee,
    };
    with_relay_log(dir, |log| log.record(input, now_ms)).unwrap_or(false)
}

impl Approved {
    /// Answers the pages with an approved card's signature, first recording an outside execution
    /// as signed for relay. The hash is computed again from the card, as it was signed; the write
    /// is best effort and never withholds the signature.
    pub(crate) fn signed(self, dir: &Path, signature: JsValue) -> DappSignStep {
        let card = &self.card;
        if is_outside_execution(&card.typed_data) {
            let hash = CheckedTypedData::check(&card.typed_data, &DAPP_POLICY.typed_data)
                .ok()
                .zip(felt::parse_non_zero(&card.address))
                .and_then(|(checked, address)| {
                    checked
                        .message_hash_for_chain(&address, &card.network.chain_id())
                        .ok()
                });
            if let Some(message_hash) = hash {
                let row = RelayRecord {
                    account_id: &card.account_id,
                    network: card.network,
                    checkable: card.relay_checkable,
                    message_hash,
                    origin: &self.origin,
                    typed_data: &card.typed_data,
                    user_fee: None,
                };
                record(dir, row, self.approved_at_ms);
            }
        }
        self.answer(Ok(signature))
    }
}
