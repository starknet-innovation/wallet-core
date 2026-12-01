//! Vault custody and NIP-59 sharing of an Argent multisig's scoped viewing key.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use wallet_core::{Felt, SecretFelt};
use zeroize::Zeroizing;

use super::{config, plan::PrivacyReadPlan, types::PrivacyError};
use crate::account_store::VaultPayload;
use crate::multisig_rpc::MultisigAuthorityRead;
use crate::multisig_store::Record;
use crate::vault_rules::{scope_id, MAX_MULTISIG_KEYS, MULTISIG_VIEWING_KEY_SCHEME};
use crate::vault_wire::{MultisigConflict, MultisigKey};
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

#[derive(Clone)]
struct Scope {
    chain_id: String,
    multisig_id: String,
    pool_address: String,
}

pub(super) struct KeyBinding {
    scope: Scope,
    identity: SecretFelt,
}

impl KeyBinding {
    pub(super) fn matches_route(&self, chain_id: &str, pool_address: &str) -> bool {
        felt::parse_non_zero(chain_id)
            .is_some_and(|chain| felt::canonical(&chain) == self.scope.chain_id)
            && felt::parse_non_zero(pool_address)
                .is_some_and(|pool| felt::canonical(&pool) == self.scope.pool_address)
    }
}

impl Scope {
    fn identity(&self, key: &SecretFelt) -> Option<SecretFelt> {
        let (_, address) = self.multisig_id.split_once(':')?;
        let address = felt::parse_non_zero(address)?;
        let pool = felt::parse_non_zero(&self.pool_address)?;
        Some(wallet_core::compute_identity_key(&address, key, &pool))
    }

    fn usable_key(&self, vault: &VaultPayload) -> Option<SecretFelt> {
        if self.status(vault) != MultisigStrk20KeyStatus::Held {
            return None;
        }
        felt::parse_sealed_private_key(&self.find(vault)?.viewing_key)
    }

    fn new(record: &Record, route: &config::Route) -> Self {
        Self {
            chain_id: felt::canonical(&route.network.chain_id()),
            multisig_id: record.id.clone(),
            pool_address: felt::canonical(&route.pool),
        }
    }

    fn names(&self, id: &str, chain: &str, pool: &str) -> bool {
        self.multisig_id == id && self.chain_id == chain && self.pool_address == pool
    }

    fn find<'a>(&self, vault: &'a VaultPayload) -> Option<&'a MultisigKey> {
        vault
            .kept
            .multisig_strk20_viewing_keys
            .iter()
            .find(|row| self.names(&row.multisig_id, &row.chain_id, &row.pool_address))
    }

    fn status(&self, vault: &VaultPayload) -> MultisigStrk20KeyStatus {
        if vault
            .kept
            .multisig_strk20_key_conflicts
            .iter()
            .any(|row| self.names(&row.multisig_id, &row.chain_id, &row.pool_address))
        {
            MultisigStrk20KeyStatus::Conflict
        } else if self.find(vault).is_some() {
            MultisigStrk20KeyStatus::Held
        } else {
            MultisigStrk20KeyStatus::Absent
        }
    }

    fn forget(&self, vault: &mut VaultPayload) {
        vault
            .kept
            .multisig_strk20_viewing_keys
            .retain(|row| !self.names(&row.multisig_id, &row.chain_id, &row.pool_address));
        vault
            .kept
            .multisig_strk20_key_conflicts
            .retain(|row| !self.names(&row.multisig_id, &row.chain_id, &row.pool_address));
    }

    fn store(&self, vault: &mut VaultPayload, key: &str) -> Result<(), CoreError> {
        if let Some(existing) = self.find(vault) {
            if existing.viewing_key == key
                || self.status(vault) == MultisigStrk20KeyStatus::Conflict
            {
                return Ok(());
            }
            let rows = &mut vault.kept.multisig_strk20_key_conflicts;
            rows.push(MultisigConflict {
                chain_id: self.chain_id.clone(),
                multisig_id: self.multisig_id.clone(),
                pool_address: self.pool_address.clone(),
            });
            rows.sort_by_cached_key(|row| {
                scope_id(&row.multisig_id, &row.chain_id, &row.pool_address)
            });
            return Ok(());
        }
        let rows = &mut vault.kept.multisig_strk20_viewing_keys;
        if rows.len() >= MAX_MULTISIG_KEYS {
            return Err(refused("multisig viewing key store is full"));
        }
        rows.push(MultisigKey {
            chain_id: self.chain_id.clone(),
            multisig_id: self.multisig_id.clone(),
            pool_address: self.pool_address.clone(),
            scheme: MULTISIG_VIEWING_KEY_SCHEME.into(),
            viewing_key: key.to_string(),
        });
        rows.sort_by_cached_key(|row| scope_id(&row.multisig_id, &row.chain_id, &row.pool_address));
        Ok(())
    }
}

/// The extension's version 1 key package. Parse by reference into the wiped rumor buffer.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Package<'a> {
    chain_id: &'a str,
    multisig_id: &'a str,
    pool_address: &'a str,
    version: u8,
    viewing_key: &'a str,
}

fn read_offer<'a>(record: &Record, content: &'a str) -> Option<Package<'a>> {
    // All canonical version 1 packages fit well within this budget.
    if content.len() > 1024 {
        return None;
    }
    let package: Package<'_> = serde_json::from_str(content).ok()?;
    (package.version == 1
        && package.multisig_id == record.id
        && crate::vault_rules::chain_id(&record.network_id).as_deref() == Some(package.chain_id)
        && felt::parse_canonical_non_zero(package.pool_address).is_some()
        && felt::parse_sealed_private_key(package.viewing_key).is_some())
    .then_some(package)
}

pub(crate) fn is_key_offer(record: &Record, content: &str) -> bool {
    read_offer(record, content).is_some()
}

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

fn signer_guids(record: &Record, read: &MultisigAuthorityRead) -> Result<Vec<String>, CoreError> {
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

fn require_local(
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
            self.commit(session, |vault| {
                scope.store(vault, offered.viewing_key)?;
                Ok(scope.status(vault) != MultisigStrk20KeyStatus::Conflict)
            })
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
        self.with_session(false, |session| {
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
                &signer_guids(&record, &read)?,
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
        let saved: Vec<_> = saved
            .into_iter()
            .map(|entry| coordination::AddressBookEntry {
                id: entry.id,
                network_id: entry.network_id,
                nostr_public_key: entry.nostr_public_key,
                public_key_x: entry.public_key_x,
            })
            .collect();
        let relay_urls = coordination::relay_urls(&coordination::load(self.data_dir())?);
        self.with_session(true, |session| {
            let record = self.multisig_record(&multisig_id)?;
            let (scope, route) = scope_for(&record)?;
            let guids = signer_guids(&record, &read)?;
            let vault = &session.payload;
            require_local(vault, route.network, &guids)?;
            if scope.status(vault) != MultisigStrk20KeyStatus::Held {
                return Err(refused("multisig viewing key is absent or in conflict"));
            }
            let row = scope
                .find(vault)
                .ok_or_else(|| refused("multisig viewing key is absent"))?;
            let phrase = vault.phrase()?;
            let own = nostr::public_key(phrase)?;
            let recipients =
                coordination::coordination_recipients(&saved, &record.network_id, &own, &guids);
            if recipients.is_empty() {
                return Err(refused(
                    "save a co-signer wallet card before sharing securely",
                ));
            }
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
            let events = recipients
                .iter()
                .filter_map(|contact| contact.nostr_public_key.as_deref())
                .map(|recipient| {
                    wallet_core::wrap_nostr_application_data(
                        phrase,
                        0,
                        0,
                        recipient,
                        coordination::MULTISIG_STRK20_KEY_IDENTIFIER,
                        &content,
                        now,
                        None,
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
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
                    let guids =
                        signer_guids(&record, &read).map_err(|_| PrivacyError::UnknownAccount)?;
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
