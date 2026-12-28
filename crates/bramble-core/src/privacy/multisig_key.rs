//! Vault custody and NIP-59 sharing of an Argent multisig's scoped viewing key.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};

use wallet_core::SecretFelt;
use zeroize::Zeroizing;

use super::plan::{PrivacyReadPlan, TokenUpkeep};
use super::{config, types::PrivacyError};
use crate::account_store::VaultPayload;
use crate::clock::ClockReading;
use crate::ffi_coordination::NostrPublishPlan;
use crate::multisig_rpc::MultisigAuthorityRead;
use crate::multisig_store::Record;
use crate::portfolio::tokens::TokenPreferences;
use crate::WalletCore;
use crate::{contacts, coordination, felt, kms, networks, nostr, CoreError, NetworkId};

#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum MultisigStrk20KeyStatus {
    Absent,
    Held,
    Conflict,
}

/// The extension's `markKeyShared(id, true)` once a key share's `recipients > 0`: held by the
/// share's `NostrPublishPlan` and recorded by its outcome, only while the key shared is still this
/// wallet's key in the unlock session that shared it.
pub(crate) struct SharedKeyMark {
    core: Weak<WalletCore>,
    generation: u64,
    binding: KeyBinding,
}

impl SharedKeyMark {
    pub(crate) fn record(&self) -> Result<(), CoreError> {
        let core = self.core.upgrade().ok_or(CoreError::Locked)?;
        let _file = super::maturity::lock_file();
        if core.lock_epoch.load(Ordering::SeqCst) != self.generation {
            return Err(CoreError::Locked);
        }
        // A key forgotten or replaced while the host published is not the one a co-owner holds.
        if core
            .multisig_viewing_key(self.generation, &self.binding)
            .is_none()
        {
            return Err(refused("multisig viewing key is absent or in conflict"));
        }
        super::callsets::mark_key_shared(core.data_dir(), &self.binding.scope.multisig_id, true)
    }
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

fn signer_guids(
    core: &WalletCore,
    record: &Record,
    read: &MultisigAuthorityRead,
    now: &ClockReading,
) -> Result<Vec<String>, CoreError> {
    if !read.in_session(
        core,
        core.lock_epoch.load(Ordering::SeqCst),
        now,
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
        let Ok((scope, _)) = scope_for(record) else {
            return Ok(false);
        };
        let saved = contacts::load(self.data_dir())?;
        let _file = super::maturity::lock_file();
        self.with_session(false, |session| {
            if self.lock_epoch.load(Ordering::SeqCst) != generation {
                return Err(CoreError::Locked);
            }
            // Recheck after the chain read, before mutating the encrypted vault.
            self.multisig_record(&record.id)?;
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
            let kept = self.commit(session, |vault| scope.store(vault, offered.viewing_key))?;
            // The sender holds this key too, so this wallet's copy is not the only one.
            if kept {
                super::callsets::mark_key_shared(self.data_dir(), &record.id, true)?;
            }
            Ok(kept)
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

    /// Whether the vault holds a viewing key for multisig `id`, under any chain or pool: what
    /// `remove_multisig_and_keys` would delete for good.
    pub(crate) fn holds_multisig_key(&self, id: &str) -> Result<bool, CoreError> {
        self.with_session(false, |session| {
            let rows = &session.payload.kept.multisig_strk20_viewing_keys;
            Ok(rows.iter().any(|row| row.multisig_id == id))
        })
    }

    /// The keys first: a failure after them leaves the record, which removal can retry, never
    /// keys a later add of the same multisig would find again. The caller holds the maturity
    /// lock (`maturity::lock_file`).
    pub(crate) fn remove_multisig_and_keys(&self, id: &str) -> Result<(), CoreError> {
        self.with_session(false, |session| {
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
            })?;
            super::callsets::remove_account(self.data_dir(), id)?;
            crate::multisig_store::remove(self.data_dir(), id)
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
        let now = self.now();
        self.with_session(false, |_| {
            let record = self.multisig_record(&multisig_id)?;
            let (_, route) = scope_for(&record)?;
            MultisigAuthorityRead::for_wallet(
                &self,
                self.lock_epoch.load(Ordering::SeqCst),
                now,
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

    /// Creates a scoped viewing key under a live authority read, or reports the existing state.
    pub fn create_multisig_strk20_key(
        &self,
        multisig_id: String,
        read: Arc<MultisigAuthorityRead>,
    ) -> Result<MultisigStrk20KeyStatus, CoreError> {
        // The shared key exists to register the multisig's private balance.
        self.require_strk20(super::Strk20Write::Register)?;
        let now = self.now();
        let _file = super::maturity::lock_file();
        self.with_session(true, |session| {
            let record = self.multisig_record(&multisig_id)?;
            let (scope, _) = scope_for(&record)?;
            signer_guids(self, &record, &read, &now)?;
            let status = scope.status(&session.payload);
            if status != MultisigStrk20KeyStatus::Absent {
                return Ok(status);
            }
            // A new key is this wallet's alone until it is shared.
            super::callsets::mark_key_shared(self.data_dir(), &multisig_id, false)?;
            let key = kms::fresh_viewing_key(&scope.chain_id, &scope.pool_address)?;
            self.commit(session, |vault| scope.store(vault, &key))?;
            Ok(MultisigStrk20KeyStatus::Held)
        })
    }

    /// Wraps the key for the saved contacts who are current signers and returns their publish.
    /// Its outcome records that a co-owner holds the key; until then, or after this wallet
    /// creates or forgets the key, preparing a registration is refused while the multisig has
    /// co-owners.
    pub fn share_multisig_strk20_key(
        self: Arc<Self>,
        multisig_id: String,
        read: Arc<MultisigAuthorityRead>,
        now: u64,
    ) -> Result<Arc<NostrPublishPlan>, CoreError> {
        self.require_strk20(super::Strk20Write::Register)?;
        let now_reading = self.now();
        let saved = contacts::load(self.data_dir())?;
        let relay_urls = coordination::relay_urls(&coordination::load(self.data_dir())?);
        self.with_session(true, |session| {
            let record = self.multisig_record(&multisig_id)?;
            let (scope, _) = scope_for(&record)?;
            let guids = signer_guids(&self, &record, &read, &now_reading)?;
            let vault = &session.payload;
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
            let identity = scope
                .usable_key(vault)
                .and_then(|key| scope.identity(&key))
                .ok_or_else(|| refused("multisig viewing key is absent"))?;
            let recipients =
                coordination::cosigner_recipients(vault, &saved, &record.network_id, &guids)?;
            NostrPublishPlan::wrap(
                vault,
                &recipients,
                coordination::MULTISIG_STRK20_KEY_IDENTIFIER,
                &content,
                now,
                &relay_urls,
                Some(SharedKeyMark {
                    core: Arc::downgrade(&self),
                    generation: self.lock_epoch.load(Ordering::SeqCst),
                    binding: KeyBinding { scope, identity },
                }),
            )
        })
    }

    /// Forgets this wallet’s key and conflict mark for the configured pool after consent.
    pub fn forget_multisig_strk20_key(&self, multisig_id: String) -> Result<(), CoreError> {
        let _file = super::maturity::lock_file();
        self.with_session(true, |session| {
            let (scope, _) = scope_for(&self.multisig_record(&multisig_id)?)?;
            super::callsets::mark_key_shared(self.data_dir(), &multisig_id, false)?;
            self.commit(session, |vault| {
                scope.forget(vault);
                Ok(())
            })
        })
    }

    /// Opens the existing private-balance plan for a shared account under live authority, over
    /// its network's tracked and curated tokens as `prepare_privacy_read` (save
    /// `preferences.persisted()` once it finishes).
    pub fn prepare_multisig_privacy_read(
        self: Arc<Self>,
        multisig_id: String,
        read: Arc<MultisigAuthorityRead>,
        preferences: Arc<TokenPreferences>,
    ) -> Result<Arc<PrivacyReadPlan>, PrivacyError> {
        let (record, binding, route, generation) =
            self.multisig_key_binding(&multisig_id, &read)?;
        let address =
            felt::parse_canonical_non_zero(&record.address).ok_or(PrivacyError::UnknownAccount)?;
        let network = route.network;
        let plan = wallet_core::privacy::plan::PrivacyReadPlan::new(
            networks::info(network),
            multisig_id,
            address,
            route,
            config::routing().limits.clone(),
        )?;
        let (plan, upkeep) = TokenUpkeep::read(preferences, network, plan)?;
        Ok(PrivacyReadPlan::for_multisig(
            &self, generation, plan, binding, upkeep,
        ))
    }
}

impl WalletCore {
    /// The multisig's stored shared key, bound to its identity under live authority, with the
    /// record, route and unlock generation it was read in.
    pub(super) fn multisig_key_binding(
        &self,
        multisig_id: &str,
        read: &MultisigAuthorityRead,
    ) -> Result<(Record, KeyBinding, config::Route, u64), PrivacyError> {
        let now = self.now();
        self.with_session(false, |session| {
            Ok((|| {
                let record = self
                    .multisig_record(multisig_id)
                    .map_err(|_| PrivacyError::UnknownAccount)?;
                let (scope, route) = scope_for(&record).map_err(|_| PrivacyError::NotConfigured)?;
                signer_guids(self, &record, read, &now)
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
        .map_err(|_| PrivacyError::Locked)?
    }
}

#[cfg(test)]
impl WalletCore {
    /// The stored shared key, for scripting discovery replies in tests.
    pub(crate) fn multisig_strk20_key_for_tests(&self, multisig_id: &str) -> SecretFelt {
        self.with_session(false, |session| {
            let record = self.multisig_record(multisig_id)?;
            let (scope, _) = scope_for(&record)?;
            scope.usable_key(&session.payload).ok_or(CoreError::Locked)
        })
        .unwrap_or_else(|_| SecretFelt::new(wallet_core::Felt::ZERO))
    }
}
