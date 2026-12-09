//! Capture mutable vault and preference state for rollback on a failed commit.

use std::collections::BTreeMap;

use super::{StoredAccount, StoredGroup, VaultPayload};
use crate::vault_provenance::Provenance;
use crate::vault_wire::{MultisigConflict, MultisigKey, OriginGrant, ShadowScope};

/// State a mutation may change, captured so a failed write can be rolled back. Viewing key
/// records zeroize themselves when the snapshot is dropped.
pub(crate) struct PayloadSnapshot {
    accounts: Vec<StoredAccount>,
    account_provenance: Option<Provenance>,
    active_account_id: Option<String>,
    backup_pending: bool,
    groups: Vec<StoredGroup>,
    hidden_account_ids: Vec<String>,
    labels: BTreeMap<String, String>,
    origin_grants: Vec<OriginGrant>,
    shadow_account_scopes: Vec<ShadowScope>,
    multisig_keys: Vec<MultisigKey>,
    multisig_conflicts: Vec<MultisigConflict>,
    rpc_overrides: BTreeMap<String, String>,
}

impl VaultPayload {
    pub(crate) fn snapshot(&self) -> PayloadSnapshot {
        PayloadSnapshot {
            accounts: self.accounts.clone(),
            account_provenance: self.account_provenance.clone(),
            active_account_id: self.active_account_id.clone(),
            backup_pending: self.backup_pending,
            groups: self.groups.clone(),
            hidden_account_ids: self.hidden_account_ids.clone(),
            labels: self.labels.clone(),
            origin_grants: self.kept.origin_grants.clone(),
            shadow_account_scopes: self.kept.shadow_account_scopes.clone(),
            multisig_keys: self.kept.multisig_strk20_viewing_keys.clone(),
            multisig_conflicts: self.kept.multisig_strk20_key_conflicts.clone(),
            rpc_overrides: self.rpc_overrides.clone(),
        }
    }

    /// Whether the sealed part (accounts, active account, the sites granted access) moved since
    /// `before`. An origin is only ever recorded beside a new account.
    pub(crate) fn vault_changed(&self, before: &PayloadSnapshot) -> bool {
        self.accounts != before.accounts
            || self.active_account_id != before.active_account_id
            || self.kept.origin_grants != before.origin_grants
            || self.kept.shadow_account_scopes != before.shadow_account_scopes
            || self.kept.multisig_strk20_viewing_keys != before.multisig_keys
            || self.kept.multisig_strk20_key_conflicts != before.multisig_conflicts
    }

    /// Whether the preferences (labels, groups, hidden accounts, backup flag) moved since `before`.
    pub(crate) fn preferences_changed(&self, before: &PayloadSnapshot) -> bool {
        self.labels != before.labels
            || self.groups != before.groups
            || self.hidden_account_ids != before.hidden_account_ids
            || self.backup_pending != before.backup_pending
    }

    /// Whether the sealed RPC overrides (`rpc_override::OVERRIDES_FILE`) moved since `before`.
    pub(crate) fn overrides_changed(&self, before: &PayloadSnapshot) -> bool {
        self.rpc_overrides != before.rpc_overrides
    }

    pub(crate) fn restore(&mut self, state: PayloadSnapshot) {
        self.accounts = state.accounts;
        self.account_provenance = state.account_provenance;
        self.active_account_id = state.active_account_id;
        self.backup_pending = state.backup_pending;
        self.groups = state.groups;
        self.hidden_account_ids = state.hidden_account_ids;
        self.labels = state.labels;
        // A key sealed for a record the rollback removed goes with it.
        let accounts = &self.accounts;
        self.held_keys
            .retain(|id, _| accounts.iter().any(|record| &record.id == id));
        self.kept.origin_grants = state.origin_grants;
        self.kept.shadow_account_scopes = state.shadow_account_scopes;
        self.kept.multisig_strk20_viewing_keys = state.multisig_keys;
        self.kept.multisig_strk20_key_conflicts = state.multisig_conflicts;
        self.rpc_overrides = state.rpc_overrides;
    }
}
