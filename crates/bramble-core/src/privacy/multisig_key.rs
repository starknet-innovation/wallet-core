//! Vault custody and NIP-59 sharing of an Argent multisig's scoped viewing key.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use wallet_core::{Felt, SecretFelt};
use zeroize::Zeroizing;

use super::{config, plan::PrivacyReadPlan, types::PrivacyError};
use crate::account_store::VaultPayload;
use crate::multisig_rpc::MultisigAuthorityRead;
use crate::multisig_store::Record;
use crate::WalletCore;
use crate::{argent_multisig, contacts, coordination, felt, networks, nostr, CoreError, NetworkId};

#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum MultisigStrk20KeyStatus {
    Absent,
    Held,
    Conflict,
}

#[derive(uniffi::Record)]
pub struct MultisigStrk20KeyShare {
    pub relay_urls: Vec<String>,
    /// One encrypted Nostr event JSON per eligible co-owner.
    pub events: Vec<String>,
}

mod record;
pub(super) use record::KeyBinding;
use record::{read_offer, Package, Scope};

pub(crate) fn is_key_offer(record: &Record, content: &str) -> bool {
    read_offer(record, content).is_some()
}

// Limit how long a completed read can authorize disclosure of a key to its signer set.
pub(crate) const AUTHORITY_MAX_AGE_MS: u64 = 120_000;

fn refused(reason: &str) -> CoreError {
    CoreError::InvalidInput {
        reason: reason.into(),
    }
}

fn random_key() -> Result<Zeroizing<String>, CoreError> {
    loop {
        let mut bytes = Zeroizing::new(wallet_core::envelope::random::<32>()?);
        // Draw uniformly from the 251-bit nonzero scalars, all below the Stark curve order.
        bytes[0] &= 7;
        let key = SecretFelt::new(Felt::from_bytes_be(&bytes));
        if *key.expose_secret() != Felt::ZERO {
            return Ok(Zeroizing::new(felt::canonical(key.expose_secret())));
        }
    }
}

fn signer_guids(
    core: &WalletCore,
    record: &Record,
    read: &MultisigAuthorityRead,
) -> Result<Vec<String>, CoreError> {
    if !read.in_session(
        core,
        core.lock_epoch.load(Ordering::SeqCst),
        &core.now(),
        AUTHORITY_MAX_AGE_MS,
    ) {
        return Err(refused("a fresh multisig authority read is required"));
    }
    if read.network().catalog_id() != record.network_id || read.address() != record.address {
        return Err(refused(
            "multisig authority read belongs to a different account",
        ));
    }
    let (_, guids) = read
        .authority()
        .ok_or_else(|| refused("multisig authority unavailable"))?;
    Ok(guids.iter().map(felt::canonical).collect())
}

pub(super) fn require_local(
    vault: &VaultPayload,
    network: NetworkId,
    guids: &[String],
) -> Result<(), CoreError> {
    if vault.accounts.iter().any(|account| {
        account.network() == network
            && crate::wallet_accounts::signing_record(vault, &account.id).is_ok()
            && account.family() != crate::AccountFamily::Braavos
            && crate::ledger::record_device(account).is_none()
            && argent_multisig::signer_guid_hex(&account.public_key)
                .is_ok_and(|guid| guids.contains(&guid))
    }) {
        Ok(())
    } else {
        Err(refused("wallet has no local multisig signer"))
    }
}

fn scope_for(record: &Record) -> Result<(Scope, config::Route), CoreError> {
    let route = NetworkId::from_catalog_id(&record.network_id)
        .and_then(config::route_for)
        .ok_or_else(|| refused("private balances are not configured for this network"))?;
    Ok((Scope::new(record, &route), route))
}

pub(super) fn callset_key(
    record: &Record,
    route: &config::Route,
    vault: &VaultPayload,
) -> Option<SecretFelt> {
    Scope::new(record, route).usable_key(vault)
}

/// Gift wraps of `content` for the saved contacts on `network_id` who are current signers.
pub(super) fn cosigner_wraps(
    vault: &VaultPayload,
    saved: &[contacts::Entry],
    network_id: &str,
    guids: &[String],
    identifier: &str,
    content: &str,
    now: u64,
) -> Result<Vec<String>, CoreError> {
    let phrase = vault.phrase()?;
    let own = nostr::public_key(phrase)?;
    let saved: Vec<_> = saved
        .iter()
        .map(|entry| coordination::AddressBookEntry {
            id: entry.id.clone(),
            network_id: entry.network_id.clone(),
            nostr_public_key: entry.nostr_public_key.clone(),
            public_key_x: entry.public_key_x.clone(),
        })
        .collect();
    let recipients = coordination::coordination_recipients(&saved, network_id, &own, guids);
    if recipients.is_empty() {
        return Err(refused(
            "save a co-signer wallet card before sharing securely",
        ));
    }
    Ok(recipients
        .iter()
        .filter_map(|contact| contact.nostr_public_key.as_deref())
        .map(|recipient| {
            wallet_core::wrap_nostr_application_data(
                phrase, 0, 0, recipient, identifier, content, now, None,
            )
        })
        .collect::<Result<Vec<_>, _>>()?)
}

impl WalletCore {
    /// An offered key is committed under the generation that opened the encrypted event.
    /// False leaves the event eligible for another sync.
    pub(crate) fn import_multisig_strk20_key(
        &self,
        generation: u64,
        record: &Record,
        event: &nostr::NostrEvent,
        guids: &[String],
    ) -> Result<bool, CoreError> {
        let Ok((scope, route)) = scope_for(record) else {
            return Ok(false);
        };
        let saved = contacts::load(self.data_dir())?;
        self.with_session(false, |session| {
            if self.lock_epoch.load(Ordering::SeqCst) != generation {
                return Err(CoreError::Locked);
            }
            // Recheck after the chain read, before mutating the encrypted vault.
            self.multisig_record(&record.id)?;
            if require_local(&session.payload, route.network, guids).is_err() {
                return Ok(false);
            }
            let Some(mut opened) = nostr::open(session.payload.phrase()?, event) else {
                return Ok(false);
            };
            let plaintext = Zeroizing::new(std::mem::take(&mut opened.content));
            if opened.identifier != coordination::MULTISIG_STRK20_KEY_IDENTIFIER
                || !coordination::is_saved_signer(
                    &saved,
                    &opened.sender_public_key,
                    &record.network_id,
                    guids,
                )
            {
                return Ok(false);
            }
            let Some(offered) = read_offer(record, &plaintext) else {
                return Ok(true);
            };
            if !scope.names(offered.multisig_id, offered.chain_id, offered.pool_address) {
                return Ok(false);
            }
            self.commit(session, |vault| scope.store(vault, offered.viewing_key))
        })
    }

    pub(super) fn multisig_viewing_key(
        &self,
        generation: u64,
        binding: &KeyBinding,
    ) -> Option<SecretFelt> {
        let scope = &binding.scope;
        self.with_session(false, |session| {
            if self.lock_epoch.load(Ordering::SeqCst) != generation {
                return Err(CoreError::Locked);
            }
            self.multisig_record(&scope.multisig_id)?;
            Ok(scope.usable_key(&session.payload).filter(|key| {
                scope.identity(key).is_some_and(|identity| {
                    identity.expose_secret() == binding.identity.expose_secret()
                })
            }))
        })
        .ok()
        .flatten()
    }

    pub(crate) fn remove_multisig_and_keys(&self, id: &str) -> Result<(), CoreError> {
        let _file = super::maturity::lock_file();
        self.with_session(false, |session| {
            super::callsets::remove_account(self.data_dir(), id)?;
            crate::multisig_store::remove(self.data_dir(), id)?;
            self.commit(session, |vault| {
                vault
                    .kept
                    .multisig_strk20_viewing_keys
                    .retain(|row| row.multisig_id != id);
                vault
                    .kept
                    .multisig_strk20_key_conflicts
                    .retain(|row| row.multisig_id != id);
                Ok(())
            })
        })
    }
}

#[uniffi::export]
impl WalletCore {
    /// Pins the authority for private actions to this wallet and its current unlock session.
    pub fn multisig_strk20_authority_read(
        self: Arc<Self>,
        multisig_id: String,
    ) -> Result<Arc<MultisigAuthorityRead>, CoreError> {
        self.with_session(false, |_| {
            let record = self.multisig_record(&multisig_id)?;
            let (_, route) = scope_for(&record)?;
            MultisigAuthorityRead::for_wallet(
                &self,
                self.lock_epoch.load(Ordering::SeqCst),
                self.now(),
                route.network,
                &record.address,
            )
        })
    }

    /// Returns the local key status for the shared account’s configured pool.
    pub fn multisig_strk20_key_status(
        &self,
        multisig_id: String,
    ) -> Result<MultisigStrk20KeyStatus, CoreError> {
        self.with_session(false, |session| {
            let (scope, _) = scope_for(&self.multisig_record(&multisig_id)?)?;
            Ok(scope.status(&session.payload))
        })
    }

    /// Creates a scoped viewing key for a live local signer, or reports the existing state.
    pub fn create_multisig_strk20_key(
        &self,
        multisig_id: String,
        read: Arc<MultisigAuthorityRead>,
    ) -> Result<MultisigStrk20KeyStatus, CoreError> {
        self.with_session(true, |session| {
            let record = self.multisig_record(&multisig_id)?;
            let (scope, route) = scope_for(&record)?;
            require_local(
                &session.payload,
                route.network,
                &signer_guids(self, &record, &read)?,
            )?;
            let status = scope.status(&session.payload);
            if status != MultisigStrk20KeyStatus::Absent {
                return Ok(status);
            }
            let key = random_key()?;
            self.commit(session, |vault| scope.store(vault, &key))?;
            Ok(MultisigStrk20KeyStatus::Held)
        })
    }

    /// Prepares encrypted wraps addressed to saved contacts who are current signers.
    pub fn share_multisig_strk20_key(
        &self,
        multisig_id: String,
        read: Arc<MultisigAuthorityRead>,
        now: u64,
    ) -> Result<MultisigStrk20KeyShare, CoreError> {
        let saved = contacts::load(self.data_dir())?;
        let relay_urls = coordination::relay_urls(&coordination::load(self.data_dir())?);
        self.with_session(true, |session| {
            let record = self.multisig_record(&multisig_id)?;
            let (scope, route) = scope_for(&record)?;
            let guids = signer_guids(self, &record, &read)?;
            let vault = &session.payload;
            require_local(vault, route.network, &guids)?;
            if scope.status(vault) != MultisigStrk20KeyStatus::Held {
                return Err(refused("multisig viewing key is absent or in conflict"));
            }
            let row = scope
                .find(vault)
                .ok_or_else(|| refused("multisig viewing key is absent"))?;
            let package = Package {
                chain_id: &scope.chain_id,
                multisig_id: &scope.multisig_id,
                pool_address: &scope.pool_address,
                version: 1,
                viewing_key: &row.viewing_key,
            };
            let content = Zeroizing::new(
                serde_json::to_string(&package)
                    .map_err(|_| refused("multisig viewing key package is invalid"))?,
            );
            let events = cosigner_wraps(
                vault,
                &saved,
                &record.network_id,
                &guids,
                coordination::MULTISIG_STRK20_KEY_IDENTIFIER,
                &content,
                now,
            )?;
            Ok(MultisigStrk20KeyShare { relay_urls, events })
        })
    }

    /// Forgets this wallet’s key and conflict mark for the configured pool after consent.
    pub fn forget_multisig_strk20_key(&self, multisig_id: String) -> Result<(), CoreError> {
        self.with_session(true, |session| {
            let (scope, _) = scope_for(&self.multisig_record(&multisig_id)?)?;
            self.commit(session, |vault| {
                scope.forget(vault);
                Ok(())
            })
        })
    }

    /// Opens the existing private-balance plan for a shared account under live authority.
    pub fn prepare_multisig_privacy_read(
        self: Arc<Self>,
        multisig_id: String,
        read: Arc<MultisigAuthorityRead>,
    ) -> Result<Arc<PrivacyReadPlan>, PrivacyError> {
        let (record, binding, route, generation) = self
            .with_session(false, |session| {
                Ok((|| {
                    let record = self
                        .multisig_record(&multisig_id)
                        .map_err(|_| PrivacyError::UnknownAccount)?;
                    let (scope, route) =
                        scope_for(&record).map_err(|_| PrivacyError::NotConfigured)?;
                    let guids = signer_guids(&self, &record, &read)
                        .map_err(|_| PrivacyError::UnknownAccount)?;
                    require_local(&session.payload, route.network, &guids)
                        .map_err(|_| PrivacyError::UnknownAccount)?;
                    let identity = scope
                        .usable_key(&session.payload)
                        .and_then(|key| scope.identity(&key))
                        .ok_or(PrivacyError::UnknownAccount)?;
                    let binding = KeyBinding { scope, identity };
                    Ok::<_, PrivacyError>((
                        record,
                        binding,
                        route,
                        self.lock_epoch.load(Ordering::SeqCst),
                    ))
                })())
            })
            .map_err(|_| PrivacyError::Locked)??;
        let address =
            felt::parse_canonical_non_zero(&record.address).ok_or(PrivacyError::UnknownAccount)?;
        let plan = wallet_core::privacy::plan::PrivacyReadPlan::new(
            networks::info(route.network),
            multisig_id,
            address,
            route,
            config::routing().limits.clone(),
        )?;
        Ok(PrivacyReadPlan::for_multisig(
            &self, generation, plan, binding,
        ))
    }
}
