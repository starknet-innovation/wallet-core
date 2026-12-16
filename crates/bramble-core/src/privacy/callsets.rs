//! Durable co-signing for an Argent multisig's pool CallSet.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use wallet_core::{Felt, SecretFelt};

use super::{
    config::{self, Route},
    maturity,
};
use crate::clock::ClockReading;
use crate::ffi_coordination::NostrPublishPlan;
use crate::multisig_rpc::MultisigAuthorityRead;
use crate::multisig_store::Record;
use crate::wallet_accounts::{sign_for, signing_record};
use crate::{contacts, coordination, felt, CoreError, NetworkId, WalletCore};

pub(crate) mod account_intent;
mod prepare;
pub(crate) mod proof_record;
pub(crate) mod relay_invite;
mod relay_round;
pub(crate) use relay_round::Received;
pub use relay_round::Strk20RelayInviteReview;
mod relay_submit;
pub use relay_submit::Strk20RelaySubmission;
mod store;
#[cfg(test)]
mod typed_relay_parity_tests;
mod typed_review;
mod window;
mod wire;
#[cfg(test)]
mod wire_parity_tests;
pub(crate) use prepare::RelayTerms;
pub use prepare::Strk20CallSetPreparation;
pub(crate) use store::FILE;
use store::{Row, Store};
pub(crate) use wire::Authorization;
pub use wire::Strk20CallSetKind;
mod refresh;
pub use refresh::Strk20ProofRefresh;
use wire::{Fragment, State};

#[derive(uniffi::Record)]
pub struct Strk20CallSetReview {
    pub id: String,
    pub account_id: String,
    pub pool_address: String,
    pub kind: Strk20CallSetKind,
    pub token_address: Option<String>,
    pub amount: Option<String>,
    pub recipient: Option<String>,
    pub threshold: u32,
    pub signed: u32,
    pub prepared_here: bool,
    pub proof_ready: bool,
    /// A relayed send or unshield's fee withdrawal, which the CallSet also signs for.
    pub fee_token_address: Option<String>,
    pub fee_amount: Option<String>,
    pub fee_recipient: Option<String>,
    /// The relay accepted this wallet's proof of it.
    pub submitted: bool,
    /// What the panel offers next (the extension's card `offer`).
    pub offer: Strk20CallSetOffer,
    /// A proof (a relay's, or an account action's) whose window can be checked and, once
    /// expired, prepared again (`refresh_multisig_strk20`).
    pub refresh: bool,
    /// The account intent this wallet's proof was proposed as. Open it rather than propose
    /// again: `propose_multisig_strk20_account` refuses while it is collecting, ready or submitted.
    pub proposed_intent_id: Option<String>,
    /// What the CallSet returns to the multisig as a private note, decoded from what the digest
    /// covers (the extension's "Keep {amount} in this multisig" lines), in order.
    pub change: Vec<Strk20CallSetChange>,
}

/// A note the CallSet keeps in the multisig: a canonical token address and a decimal amount.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct Strk20CallSetChange {
    pub token_address: String,
    pub amount: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum Strk20CallSetOffer {
    /// A local signer of this wallet has not signed a collecting round.
    Sign,
    /// Return the fragments to co-owners.
    Share,
    /// This wallet holds the relay proof (`submit_multisig_strk20_relay`).
    Send,
}

// The caller holds the maturity lock and the unlocked session.
pub(super) fn remove_account(dir: &std::path::Path, id: &str) -> Result<(), CoreError> {
    relay_invite::remove_account(dir, id)?;
    Store::load(dir)?.remove_account(dir, id)
}

// The caller holds the maturity lock.
pub(super) fn mark_key_shared(
    dir: &std::path::Path,
    id: &str,
    shared: bool,
) -> Result<(), CoreError> {
    Store::load(dir)?.mark_key_shared(dir, id, shared)
}

/// The extension's `MULTISIG_STRK20_SHARE_FIRST`.
pub(crate) const MULTISIG_STRK20_SHARE_FIRST: &str = "Share the key with a co-owner first.";

/// The extension's `soleKeyCopy` gate on registering or depositing: refused while the multisig
/// has a signer this wallet holds no account for and no co-owner is known to hold the key, since
/// losing this vault would then lock the private balance for everyone. The caller holds the
/// maturity lock.
pub(super) fn require_shared_key(
    dir: &std::path::Path,
    vault: &crate::account_store::VaultPayload,
    record: &Record,
    network: NetworkId,
    signer_public_keys: &[String],
) -> Result<(), CoreError> {
    let own: Vec<_> = vault
        .accounts
        .iter()
        .filter(|account| account.network() == network)
        .filter_map(|account| felt::parse_non_zero(&account.public_key))
        .collect();
    let co_owners = signer_public_keys
        .iter()
        .any(|key| felt::parse_non_zero(key).is_none_or(|key| !own.contains(&key)));
    if co_owners && !Store::load(dir)?.is_key_shared(&record.id) {
        return Err(refused(MULTISIG_STRK20_SHARE_FIRST));
    }
    Ok(())
}

/// The intent `row`'s proof was proposed as, while it is stored.
fn proposed_intent(
    dir: &std::path::Path,
    row: &Row,
) -> Result<Option<wallet_core::send::multisig_intent::SigningIntent>, CoreError> {
    match row.held.as_ref().and_then(|held| held.intent.as_deref()) {
        Some(id) => crate::multisig_intents::get(dir, id),
        None => Ok(None),
    }
}

/// The extension's `putProof` live set: an intent still collecting, ready or submitted keeps
/// its proof.
fn is_live(intent: &wallet_core::send::multisig_intent::SigningIntent) -> bool {
    use wallet_core::send::multisig_intent::IntentState;
    matches!(
        intent.state,
        IntentState::Collecting | IntentState::Ready | IntentState::Submitted
    )
}

fn refused(reason: &str) -> CoreError {
    CoreError::InvalidInput {
        reason: reason.into(),
    }
}

/// `CoreError::Strk20PriorWriteUnresolved`: the earlier write may still land; unlock may clear it.
fn prior_unresolved(reason: &str) -> CoreError {
    CoreError::Strk20PriorWriteUnresolved {
        reason: reason.into(),
    }
}

/// `CoreError::Strk20PriorWriteInFlight`: a live claim holds the scope; unlock would refuse too.
fn prior_in_flight(reason: &str) -> CoreError {
    CoreError::Strk20PriorWriteInFlight {
        reason: reason.into(),
    }
}

fn route_for(record: &Record) -> Result<Route, CoreError> {
    NetworkId::from_catalog_id(&record.network_id)
        .and_then(config::route_for)
        .ok_or_else(|| refused("STRK20 pool unavailable"))
}

fn live_authority(
    wallet: &WalletCore,
    read: &MultisigAuthorityRead,
    record: &Record,
    now: &ClockReading,
) -> Result<(u32, Vec<Felt>), CoreError> {
    if !read.in_session(
        wallet,
        wallet.lock_epoch.load(Ordering::SeqCst),
        now,
        super::multisig_key::AUTHORITY_MAX_AGE_MS,
    ) || read.network().catalog_id() != record.network_id
        || read.address() != record.address
    {
        return Err(refused("a fresh multisig authority read is required"));
    }
    read.authority()
        .ok_or_else(|| refused("multisig authority unavailable"))
}

fn card(
    vault: &crate::account_store::VaultPayload,
    row: &Row,
    record: &Record,
    route: &Route,
    authority: &(u32, Vec<Felt>),
    key: &SecretFelt,
) -> Result<Strk20CallSetReview, CoreError> {
    use wallet_core::privacy::proof::ReviewedAction;
    let auth = &row.authorization;
    let (action, fee) = auth.review(record, route, authority, key)?;
    let change = auth.change(record, route, key)?;
    // The extension's relay row: this wallet's proof of a send or unshield.
    let relay = auth.request.is_relayed() && row.held.as_ref().is_some_and(|held| held.proved);
    // A Ledger account signs a CallSet only on its device, which this wallet has no path for yet
    // (`sign_multisig_strk20_callset` refuses it), so it is never offered `Sign`.
    let unsigned = vault.accounts.iter().any(|account| {
        account.network() == route.network
            && !matches!(account.key, crate::account_store::KeySource::Ledger(_))
            && auth.signer_public_keys.contains(&account.public_key)
            && !auth
                .fragments
                .iter()
                .any(|part| part.public_key == account.public_key)
    });
    let (kind, token, amount, recipient) = match action {
        ReviewedAction::Register => (Strk20CallSetKind::Register, None, None, None),
        ReviewedAction::Deposit {
            token,
            amount,
            recipient,
        } => (
            Strk20CallSetKind::Deposit,
            Some(token),
            Some(amount),
            recipient,
        ),
        ReviewedAction::Transfer {
            token,
            amount,
            recipient,
        } => (
            Strk20CallSetKind::Transfer,
            Some(token),
            Some(amount),
            Some(recipient),
        ),
        ReviewedAction::Withdraw {
            token,
            amount,
            recipient,
        } => (
            Strk20CallSetKind::Withdraw,
            Some(token),
            Some(amount),
            Some(recipient),
        ),
        _ => return Err(refused("unsupported STRK20 CallSet action")),
    };
    Ok(Strk20CallSetReview {
        id: auth.id.clone(),
        account_id: auth.account_id.clone(),
        pool_address: felt::canonical(&route.pool),
        kind,
        token_address: token.as_ref().map(felt::canonical),
        amount: amount.map(|amount| amount.to_biguint().to_string()),
        recipient: recipient.as_ref().map(felt::canonical),
        threshold: auth.threshold,
        signed: auth.fragments.len() as u32,
        prepared_here: row.held.is_some(),
        proof_ready: row.held.as_ref().is_some_and(|held| held.proved),
        fee_token_address: fee.map(|fee| felt::canonical(&fee.token)),
        fee_amount: fee.map(|fee| fee.amount.to_string()),
        fee_recipient: fee.map(|fee| felt::canonical(&fee.recipient)),
        submitted: row.held.as_ref().is_some_and(|held| held.submitted),
        offer: if relay {
            Strk20CallSetOffer::Send
        } else if auth.state == State::Collecting && unsigned {
            Strk20CallSetOffer::Sign
        } else {
            Strk20CallSetOffer::Share
        },
        refresh: row.held.as_ref().is_some_and(|held| held.proved),
        proposed_intent_id: row.held.as_ref().and_then(|held| held.intent.clone()),
        change: change
            .iter()
            .map(|(token, amount)| Strk20CallSetChange {
                token_address: felt::canonical(token),
                amount: amount.to_biguint().to_string(),
            })
            .collect(),
    })
}

impl WalletCore {
    pub(crate) fn import_strk20_callset(
        &self,
        generation: u64,
        record: &Record,
        sender: &str,
        authority: (u32, Vec<Felt>),
        authorization: Authorization,
    ) -> Result<bool, CoreError> {
        let _file = maturity::lock_file();
        let route = route_for(record)?;
        let guids = authority.1.iter().map(felt::canonical).collect::<Vec<_>>();
        let saved = contacts::load(self.data_dir())?;
        if !coordination::is_saved_signer(&saved, sender, &record.network_id, &guids) {
            return Ok(true);
        }
        self.with_session(false, |session| {
            if self.lock_epoch.load(Ordering::SeqCst) != generation {
                return Err(CoreError::Locked);
            }
            let current = self.multisig_record(&record.id)?;
            let Some(key) = super::multisig_key::callset_key(&current, &route, &session.payload)
            else {
                return Ok(false);
            };
            if authorization
                .review(&current, &route, &authority, &key)
                .is_err()
            {
                return Ok(true);
            }
            // A conflict is final, as the extension's; only a full store waits for a retry.
            Store::load(self.data_dir())?.upsert(self.data_dir(), authorization, None, |row| {
                row.is_sound(&current, &route, &key)
            })?;
            Ok(true)
        })
    }
}

#[uniffi::export]
impl WalletCore {
    /// Builds co-signing cards from calls checked against this wallet's viewing key and live authority.
    pub fn multisig_strk20_callsets(
        &self,
        multisig_id: String,
        read: Arc<MultisigAuthorityRead>,
    ) -> Result<Vec<Strk20CallSetReview>, CoreError> {
        let now_reading = self.now();
        let _file = maturity::lock_file();
        self.with_session(false, |session| {
            let record = self.multisig_record(&multisig_id)?;
            let route = route_for(&record)?;
            let authority = live_authority(self, &read, &record, &now_reading)?;
            let key = super::multisig_key::callset_key(&record, &route, &session.payload)
                .ok_or_else(|| refused("multisig viewing key unavailable"))?;
            Ok(Store::load(self.data_dir())?
                .rows
                .iter()
                .filter(|row| row.authorization.account_id == multisig_id)
                .filter_map(|row| {
                    card(&session.payload, row, &record, &route, &authority, &key).ok()
                })
                .collect())
        })
    }

    /// Forgets the CallSet `callset_id` of `multisig_id` on this device: its authorization, held
    /// request and proof. A mobile addition (the extension only evicts its oldest ready round when
    /// full). Refused while an intent proposed from it is collecting, ready or submitted, or once
    /// the relay accepted its proof. No maturity claim outlives a preparation, so none is held
    /// here; the maturity journal is never touched. A co-owner's copy is unaffected.
    pub fn discard_multisig_strk20_callset(
        &self,
        multisig_id: String,
        callset_id: String,
    ) -> Result<(), CoreError> {
        let _file = maturity::lock_file();
        self.with_session(false, |_| {
            let mut store = Store::load(self.data_dir())?;
            let row = store.get(&callset_id)?;
            if row.authorization.account_id != multisig_id {
                return Err(refused("STRK20 CallSet authorization not found"));
            }
            self.require_strk20(row.authorization.request.kind.into())?;
            if row.held.as_ref().is_some_and(|held| held.submitted) {
                return Err(refused("The relay already accepted this proof"));
            }
            if proposed_intent(self.data_dir(), row)?.is_some_and(|intent| is_live(&intent)) {
                return Err(refused("This request is already proposed"));
            }
            store.discard(self.data_dir(), &callset_id)
        })
    }

    /// Approves the reviewed digest with a local Stark signer and durably saves its fragment.
    pub fn sign_multisig_strk20_callset(
        &self,
        id: String,
        signer_account_id: String,
        read: Arc<MultisigAuthorityRead>,
    ) -> Result<Strk20CallSetReview, CoreError> {
        let now_reading = self.now();
        let _file = maturity::lock_file();
        self.with_session(true, |session| {
            let mut store = Store::load(self.data_dir())?;
            let row = store.get(&id)?;
            let auth = &row.authorization;
            self.require_strk20(auth.request.kind.into())?;
            let record = self.multisig_record(&auth.account_id)?;
            let route = route_for(&record)?;
            let authority = live_authority(self, &read, &record, &now_reading)?;
            let key = super::multisig_key::callset_key(&record, &route, &session.payload)
                .ok_or_else(|| refused("multisig viewing key unavailable"))?;
            auth.review(&record, &route, &authority, &key)?;
            let signer = signing_record(&session.payload, &signer_account_id)?;
            if signer.network() != route.network
                || !auth.signer_public_keys.contains(&signer.public_key)
            {
                return Err(refused("selected account is not a current multisig signer"));
            }
            if auth.state == State::Ready
                || auth
                    .fragments
                    .iter()
                    .any(|part| part.public_key == signer.public_key)
            {
                return card(&session.payload, row, &record, &route, &authority, &key);
            }
            let sig = sign_for(&session.payload, signer, &auth.hash)?;
            let mut updated = auth.clone();
            updated.insert(Fragment {
                public_key: sig.public_key,
                r: sig.r,
                s: sig.s,
            });
            updated.review(&record, &route, &authority, &key)?;
            if !store.upsert(self.data_dir(), updated, None, |row| {
                row.is_sound(&record, &route, &key)
            })? {
                return Err(refused("STRK20 CallSet authorization conflict"));
            }
            card(
                &session.payload,
                store.get(&id)?,
                &record,
                &route,
                &authority,
                &key,
            )
        })
    }

    /// Wraps the versioned authorization package for the saved current co-signers and returns
    /// their publish.
    pub fn share_multisig_strk20_callset(
        &self,
        id: String,
        read: Arc<MultisigAuthorityRead>,
        now: u64,
    ) -> Result<Arc<NostrPublishPlan>, CoreError> {
        let now_reading = self.now();
        let _file = maturity::lock_file();
        let saved = contacts::load(self.data_dir())?;
        let relay_urls = coordination::relay_urls(&coordination::load(self.data_dir())?);
        self.with_session(true, |session| {
            let store = Store::load(self.data_dir())?;
            let auth = &store.get(&id)?.authorization;
            self.require_strk20(auth.request.kind.into())?;
            let record = self.multisig_record(&auth.account_id)?;
            let route = route_for(&record)?;
            let authority = live_authority(self, &read, &record, &now_reading)?;
            let key = super::multisig_key::callset_key(&record, &route, &session.payload)
                .ok_or_else(|| refused("multisig viewing key unavailable"))?;
            auth.review(&record, &route, &authority, &key)?;
            let guids = authority.1.iter().map(felt::canonical).collect::<Vec<_>>();
            let content = serde_json::to_string(&wire::Package {
                version: 1,
                kind: "call-set".into(),
                authorization: auth,
            })
            .map_err(|_| refused("STRK20 CallSet package is invalid"))?;
            if content.len() > 30_000 {
                return Err(refused("STRK20 CallSet package is too large to share"));
            }
            let vault = &session.payload;
            let recipients =
                coordination::cosigner_recipients(vault, &saved, &record.network_id, &guids)?;
            NostrPublishPlan::wrap(
                vault,
                &recipients,
                coordination::MULTISIG_STRK20_AUTHORIZATION_IDENTIFIER,
                &content,
                now,
                &relay_urls,
                None,
            )
        })
    }
}
