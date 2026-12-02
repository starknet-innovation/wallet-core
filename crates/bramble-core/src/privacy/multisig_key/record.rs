//! Versioned viewing key records and scope operations behind the encrypted vault.

use serde::{Deserialize, Serialize};
use wallet_core::SecretFelt;

use crate::vault_rules::{scope_id, MAX_MULTISIG_KEYS, MULTISIG_VIEWING_KEY_SCHEME};
use crate::vault_wire::{MultisigConflict, MultisigKey};

use super::{config, felt, refused, CoreError, MultisigStrk20KeyStatus, Record};
use crate::account_store::VaultPayload;

#[derive(Clone)]
pub(super) struct Scope {
    pub(super) chain_id: String,
    pub(super) multisig_id: String,
    pub(super) pool_address: String,
}

pub(in crate::privacy) struct KeyBinding {
    pub(super) scope: Scope,
    pub(super) identity: SecretFelt,
}

impl KeyBinding {
    pub(in crate::privacy) fn matches_route(&self, chain_id: &str, pool_address: &str) -> bool {
        felt::parse_non_zero(chain_id)
            .is_some_and(|chain| felt::canonical(&chain) == self.scope.chain_id)
            && felt::parse_non_zero(pool_address)
                .is_some_and(|pool| felt::canonical(&pool) == self.scope.pool_address)
    }
}

impl Scope {
    pub(super) fn identity(&self, key: &SecretFelt) -> Option<SecretFelt> {
        let (_, address) = self.multisig_id.split_once(':')?;
        let address = felt::parse_non_zero(address)?;
        let pool = felt::parse_non_zero(&self.pool_address)?;
        Some(wallet_core::compute_identity_key(&address, key, &pool))
    }

    pub(super) fn usable_key(&self, vault: &VaultPayload) -> Option<SecretFelt> {
        if self.status(vault) != MultisigStrk20KeyStatus::Held {
            return None;
        }
        felt::parse_sealed_private_key(&self.find(vault)?.viewing_key)
    }

    pub(super) fn new(record: &Record, route: &config::Route) -> Self {
        Self {
            chain_id: felt::canonical(&route.network.chain_id()),
            multisig_id: record.id.clone(),
            pool_address: felt::canonical(&route.pool),
        }
    }

    pub(super) fn names(&self, id: &str, chain: &str, pool: &str) -> bool {
        self.multisig_id == id && self.chain_id == chain && self.pool_address == pool
    }

    pub(super) fn find<'a>(&self, vault: &'a VaultPayload) -> Option<&'a MultisigKey> {
        vault
            .kept
            .multisig_strk20_viewing_keys
            .iter()
            .find(|row| self.names(&row.multisig_id, &row.chain_id, &row.pool_address))
    }

    pub(super) fn status(&self, vault: &VaultPayload) -> MultisigStrk20KeyStatus {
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

    pub(super) fn forget(&self, vault: &mut VaultPayload) {
        vault
            .kept
            .multisig_strk20_viewing_keys
            .retain(|row| !self.names(&row.multisig_id, &row.chain_id, &row.pool_address));
        vault
            .kept
            .multisig_strk20_key_conflicts
            .retain(|row| !self.names(&row.multisig_id, &row.chain_id, &row.pool_address));
    }

    /// Whether the offered key was kept or matches the key already in the vault.
    pub(super) fn store(&self, vault: &mut VaultPayload, key: &str) -> Result<bool, CoreError> {
        if let Some(existing) = self.find(vault) {
            if existing.viewing_key == key {
                return Ok(true);
            }
            if self.status(vault) == MultisigStrk20KeyStatus::Conflict {
                return Ok(false);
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
            return Ok(false);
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
        Ok(true)
    }
}

/// The extension's version 1 key package. Parse by reference into the wiped rumor buffer.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Package<'a> {
    pub(super) chain_id: &'a str,
    pub(super) multisig_id: &'a str,
    pub(super) pool_address: &'a str,
    pub(super) version: u8,
    pub(super) viewing_key: &'a str,
}

pub(super) fn read_offer<'a>(record: &Record, content: &'a str) -> Option<Package<'a>> {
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
