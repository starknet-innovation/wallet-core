//! `wallet_signTypedData` for a presented Argent multisig (the extension's
//! `provider/multisig-dapp-sign.ts`). A threshold of 1 with a signer this wallet holds returns the
//! aggregate the account's `is_valid_signature` accepts (`serializeArgentMultisigSignature`: the
//! count, then `Signer::Starknet`, key, `r`, `s`). A higher threshold cannot be completed in one
//! wallet, so the request is refused before a card is queued, as is a multisig whose signers are
//! not known yet or that this wallet holds no signer for.
//!
//! At approval the host first makes the account's authority read (`DappSignStep::Read`, the same
//! loop as a single signer's live read): its class at one pinned block must be the pinned Argent
//! multisig (`MULTISIG_CLASS`) and its threshold and signers the watched record's
//! (`freshSignerConfig`). Then, under one session hold, every queue check runs again (the site, the
//! grant, the multisig still presented, the document and an outside execution's review, now
//! refusing a lookalike payee), and the member's key signs the card's hash.
//!
//! Refusals carry the extension's sentences with code 163 (`siteError`); losing the grant or the
//! presentation is UNKNOWN_ERROR, as "origin not connected" maps. A signer this wallet holds is a
//! vault account on the multisig's network whose key the vault holds (phrase-derived or imported)
//! and whose GUID is a current signer; a Ledger member does not sign here.

use std::sync::Arc;

use starknet_wallet_core::accounts::multisig::{signer_guid, ArgentMultisigConfig};
use starknet_wallet_core::accounts::multisig_read::{
    MultisigAuthorityRead, MultisigAuthorityStatus,
};
use starknet_wallet_core::dapp::{Site, Stage, WalletRpcError};
use starknet_wallet_core::js::json::JsValue;
use starknet_wallet_core::send::multisig_invoke::{serialize_signature, MultisigSignature};

use crate::account_store::{KeySource, StoredAccount, VaultPayload};
use crate::dapp_multisig::{presented, Presented};
use crate::dapp_session::DappSession;
use crate::dapp_sign::{card_for, refused, reviewed_hash, Approved, ReviewInputs, SignCard};
use crate::dapp_sign_read::{DappSignStep, PendingSign, SignStage};
use crate::multisig_store::Record;
use crate::networks::NetworkId;
use crate::wallet::guard;
use crate::wallet_accounts::sign_for;
use crate::{felt, multisig_constants};

const SIGNER_MISSING: &str = "This wallet doesn't hold a signer for this multisig.";
const THRESHOLD: &str = "This multisig needs more than one signer.";
pub(crate) const SIGNERS_UNAVAILABLE: &str = "This multisig's signers aren't available yet.";
/// The live class is not the pinned Argent multisig (`MULTISIG_CLASS`).
pub(crate) const CLASS: &str = "This multisig isn't the pinned account.";
/// The live signer set no longer matches the watched record (`MULTISIG_CHANGED`).
pub(crate) const CHANGED: &str = "This multisig changed since this request was reviewed.";

fn saying(message: &'static str) -> WalletRpcError {
    WalletRpcError::unknown_saying(message)
}

/// `multisigMemberAccount`: a vault account on `network` whose held key is one of the signers.
pub(crate) fn member<'a>(
    payload: &'a VaultPayload,
    signer_public_keys: &[String],
    network: &str,
) -> Option<&'a StoredAccount> {
    let guid = |key: &str| felt::parse(key).and_then(|key| signer_guid(&key).ok());
    let guids: Vec<_> = signer_public_keys
        .iter()
        .filter_map(|key| guid(key))
        .collect();
    payload.accounts.iter().find(|account| {
        account.network == network
            && matches!(account.key, KeySource::Phrase(_) | KeySource::Imported)
            && guid(&account.public_key).is_some_and(|own| guids.contains(&own))
    })
}

/// `refuseUnsignedMultisig`: the threshold-1 configuration and the member that signs for it, or
/// why this wallet cannot finish a signature for `record`.
fn signer<'a>(
    record: &Record,
    payload: &'a VaultPayload,
) -> Result<(ArgentMultisigConfig, &'a StoredAccount), WalletRpcError> {
    let config = record
        .current_config
        .as_ref()
        .ok_or_else(|| saying(SIGNERS_UNAVAILABLE))?;
    if config.threshold != 1 {
        return Err(saying(THRESHOLD));
    }
    let member = member(payload, &config.signer_public_keys, &record.network_id)
        .ok_or_else(|| saying(SIGNER_MISSING))?;
    let config = ArgentMultisigConfig {
        threshold: config.threshold,
        signer_public_keys: config.signer_public_keys.clone(),
    };
    Ok((config, member))
}

/// The presented multisig the site may sign with now: granted (else UNKNOWN_ERROR, as "origin not
/// connected") and still in the registry, with its network.
fn granted<'a>(
    site: &Site<'_>,
    multisig: &'a Presented,
) -> Result<(&'a Record, NetworkId), WalletRpcError> {
    let record = multisig.record.as_ref().ok_or_else(refused)?;
    let network = NetworkId::from_catalog_id(&record.network_id).ok_or_else(refused)?;
    site.granted()
        .filter(|account| account.id == record.id)
        .map(|_| (record, network))
        .ok_or_else(refused)
}

/// The card a presented multisig's typed data queues as (`queuedMultisigSignBlock`, then the
/// document's checks), or why it is refused before any card.
pub(crate) fn admit(
    site: &Site<'_>,
    multisig: &Presented,
    payload: &VaultPayload,
    typed_data: &JsValue,
    inputs: Option<&ReviewInputs>,
) -> Result<SignCard, WalletRpcError> {
    let (record, network) = granted(site, multisig)?;
    signer(record, payload)?;
    card_for(
        &record.id,
        &record.address,
        network,
        typed_data,
        inputs,
        true,
    )
}

/// The authority read's verdict against the stored configuration (the extension's class check,
/// then `freshSignerConfig`).
fn live_refusal(read: &MultisigAuthorityRead, record: &Record) -> Option<WalletRpcError> {
    match read.status() {
        Some(MultisigAuthorityStatus::Available) => {}
        Some(MultisigAuthorityStatus::Undeployed | MultisigAuthorityStatus::UnsupportedClass) => {
            return Some(saying(CLASS))
        }
        _ => return Some(saying(SIGNERS_UNAVAILABLE)),
    }
    // Anything missing here fails closed: nothing unread is ever taken to match.
    let class = multisig_constants::argent_multisig_class();
    let stored = record.current_config.as_ref().and(
        starknet_wallet_core::accounts::multisig_records::authority(record, class),
    );
    let (Some(stored), Some((threshold, guids))) = (stored, read.authority()) else {
        return Some(saying(SIGNERS_UNAVAILABLE));
    };
    let guids: Vec<String> = guids.iter().map(felt::canonical).collect();
    (stored.threshold != threshold || stored.signer_guids != guids).then(|| saying(CHANGED))
}

/// The approved card's aggregate signature, if every check still holds under this session hold.
fn sign(
    site: &Site<'_>,
    multisig: Option<&Presented>,
    payload: &VaultPayload,
    approved: &Approved,
    read: &MultisigAuthorityRead,
    inputs: Option<&ReviewInputs>,
) -> Result<JsValue, WalletRpcError> {
    let card = &approved.card;
    if site.blocked || approved.reviewed_account_id != card.account_id {
        return Err(refused());
    }
    let (record, network) = granted(site, multisig.ok_or_else(refused)?)?;
    if record.id != card.account_id || network != card.network {
        return Err(refused());
    }
    let (hash, _) = reviewed_hash(
        &card.address,
        network,
        &card.typed_data,
        inputs,
        Stage::Sign,
    )?;
    let (config, member) = signer(record, payload)?;
    if let Some(refusal) = live_refusal(read, record) {
        return Err(refusal);
    }
    let signature = sign_for(payload, member, &felt::canonical(&hash)).map_err(|_| refused())?;
    let class = multisig_constants::argent_multisig_class();
    serialize_signature(&[MultisigSignature::from(signature)], &config, class)
        .map(|felts| JsValue::Array(felts.into_iter().map(JsValue::String).collect()))
        .map_err(|_| refused())
}

impl DappSession {
    /// Starts an approved multisig card's authority read: the host's first `Read`.
    pub(crate) fn start_multisig_sign(
        &self,
        approval_id: String,
        approved: Approved,
    ) -> DappSignStep {
        let card = &approved.card;
        let class = multisig_constants::argent_multisig_class();
        match MultisigAuthorityRead::new(card.network, &card.address, class) {
            Ok(read) => self.step_multisig_sign(approval_id, approved, read),
            Err(_) => approved.answer(Err(refused())),
        }
    }

    /// Hands the host the read's next request, or signs once the read is decided.
    pub(crate) fn step_multisig_sign(
        &self,
        approval_id: String,
        approved: Approved,
        mut read: MultisigAuthorityRead,
    ) -> DappSignStep {
        if let Some(request) = read.next_request() {
            let network = approved.card.network;
            let (id, body) = (request.id, request.body);
            let stage = SignStage::Multisig(Box::new(read));
            guard(&self.state)
                .signing
                .insert(approval_id, PendingSign { approved, stage });
            return DappSignStep::Read { network, id, body };
        }
        let card = &approved.card;
        // Read fresh, so a contact or payment made since queueing is checked against.
        let inputs = self.review_inputs_for(card.network);
        let inputs = inputs.filter(|_| crate::dapp_sign::is_outside_execution(&card.typed_data));
        let wallet = Arc::clone(&self.wallet);
        let signed = self.with_site(&approved.origin, card.network, true, |site, session| {
            let session = session.ok_or(crate::CoreError::Locked)?;
            let multisig = presented(wallet.data_dir(), session);
            let payload = &session.payload;
            Ok(sign(
                site,
                multisig.as_ref(),
                payload,
                &approved,
                &read,
                inputs.as_ref(),
            ))
        });
        approved.answer(signed.unwrap_or_else(|_| Err(refused())))
    }
}
