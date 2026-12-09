//! Wallet metadata files kept beside `vault.json`: contacts, shared accounts, coordination
//! checkpoints, and the wallet's preferences (labels, groups, hidden accounts, the backup flag).
//! Contacts and RPC overrides are sealed under the vault's data key (`read_sealed`,
//! `write_sealed`; audit L1): a local writer could otherwise swap a payee or redirect every
//! chain read. They inherit the data directory's protection (iOS complete file protection and
//! backup exclusion; Android `noBackupFilesDir`).
//!
//! Every file is `{"version":1, …}`, written with the vault's temp-file, `sync_all`, rename,
//! directory-sync sequence, so an interrupted write never leaves a truncated file and a completed
//! one has reached the disk. Reading fails closed: an unreadable or invalid file is an error that
//! names the file, never silently reset to empty.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use wallet_core::container::SealedPayload;
use wallet_core::side_file;

use crate::account_store::{self, PayloadSnapshot, VaultPayload};
use crate::groups::StoredGroup;
use crate::networks::{self, NetworkId};
use crate::vault::Envelope;
use crate::wallet::Session;
use crate::{rpc_override, CoreError};

/// The contacts file (the extension's address book), sealed.
pub const CONTACTS: &str = "contacts.json";
/// The shared-account registry.
pub const MULTISIGS: &str = "multisigs.json";
/// Relay choice and sync checkpoints.
pub const COORDINATION: &str = "coordination.json";
/// Multisig signing intents: frozen transactions and their co-signers' signatures.
pub const MULTISIG_INTENTS: &str = "multisig-intents.json";
/// Account labels, groups, hidden accounts, RPC overrides and the backup flag: the extension keeps
/// all but the flag in its preferences rather than the vault, and the flag is mobile's own.
pub const PREFERENCES: &str = "preferences.json";
/// Largest metadata file the core will read.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

fn unreadable(file: &str) -> CoreError {
    CoreError::Storage {
        reason: format!("{file} unreadable"),
    }
}

/// Reads `file`; `Ok(None)` when it does not exist yet.
pub fn read<T: DeserializeOwned>(dir: &Path, file: &str) -> Result<Option<T>, CoreError> {
    let path = dir.join(file);
    match fs::metadata(&path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(unreadable(file)),
        Ok(meta) if meta.len() > MAX_FILE_BYTES => return Err(unreadable(file)),
        Ok(_) => {}
    }
    let text = fs::read_to_string(&path).map_err(|_| unreadable(file))?;
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|_| unreadable(file))
}

/// Writes `file` atomically, through the vault's one durable-write path (`files::write_atomic`).
pub fn write<T: Serialize>(dir: &Path, file: &str, value: &T) -> Result<(), CoreError> {
    let failed = || CoreError::Storage {
        reason: format!("{file} not written"),
    };
    let body = serde_json::to_vec(value).map_err(|_| failed())?;
    crate::files::write_atomic(dir, file, &body).map_err(|_| failed())
}

/// The vault's data key and lineage, which seal a side file (`wallet_core::side_file`). Only an
/// unlocked wallet has one.
#[derive(Clone, Copy)]
pub(crate) struct SideKey<'a> {
    pub dek: &'a [u8; 32],
    pub lineage: &'a str,
}

impl<'a> SideKey<'a> {
    /// The key of the vault whose data key is `dek`, opened from `slot`.
    pub(crate) fn new(dek: &'a [u8; 32], slot: &'a Envelope) -> Self {
        Self {
            dek,
            lineage: &slot.lineage,
        }
    }
}

impl Session {
    /// The key this session's side files are sealed under.
    pub(crate) fn side_key(&self) -> SideKey<'_> {
        SideKey::new(&self.dek, &self.password_slot)
    }
}

/// A side file as read under one vault's key.
pub(crate) enum Sealed<T> {
    /// No file yet.
    Absent,
    /// A file that does not open under the key: written in clear (as before audit L1), by
    /// another vault, or edited on disk. Never honoured.
    Foreign,
    Opened(T),
}

/// Reads `file` sealed under `key` as `scope`. A file that cannot be read, is not JSON or is
/// oversize is `Foreign`, as one sealed under another key: a local writer must not turn a junk
/// file into an error every later read and save repeats. Only a document that opens under the
/// key and then does not parse fails as unreadable.
pub(crate) fn read_sealed<T: DeserializeOwned>(
    dir: &Path,
    file: &str,
    key: SideKey<'_>,
    scope: &str,
) -> Result<Sealed<T>, CoreError> {
    let value = match read::<serde_json::Value>(dir, file) {
        Ok(None) => return Ok(Sealed::Absent),
        Ok(Some(value)) => value,
        Err(_) => return Ok(Sealed::Foreign),
    };
    let opened = serde_json::from_value::<SealedPayload>(value)
        .ok()
        .and_then(|sealed| side_file::open(key.dek, key.lineage, scope, &sealed).ok());
    let Some(plain) = opened else {
        return Ok(Sealed::Foreign);
    };
    serde_json::from_slice(&plain)
        .map(Sealed::Opened)
        .map_err(|_| unreadable(file))
}

/// Seals `value` under `key` as `scope` and writes it as `file`.
pub(crate) fn write_sealed<T: Serialize>(
    dir: &Path,
    file: &str,
    key: SideKey<'_>,
    scope: &str,
    value: &T,
) -> Result<(), CoreError> {
    let failed = || CoreError::Storage {
        reason: format!("{file} not written"),
    };
    let plain = wallet_core::Zeroizing::new(serde_json::to_vec(value).map_err(|_| failed())?);
    let sealed = side_file::seal(key.dek, key.lineage, scope, &plain).map_err(|_| failed())?;
    write(dir, file, &sealed)
}

/// Removes every metadata file but the preferences (and the sites the browser has seen); called
/// when the wallet is deleted, before
/// the vault goes. The preferences hold the backup flag, so a delete that fails after this still
/// leaves a wallet that owes its backup; they go after the vault (`remove`), and a new wallet
/// overwrites any left behind.
pub fn remove_all(dir: &Path) -> Result<(), CoreError> {
    crate::privacy::callsets::proof_record::remove_all(dir)?;
    [
        CONTACTS,
        rpc_override::OVERRIDES_FILE,
        MULTISIGS,
        COORDINATION,
        MULTISIG_INTENTS,
        crate::privacy::callsets::FILE,
        crate::dapp::ORIGIN_HISTORY_FILE,
        crate::ffi_nft_watched::NFT_FILE,
        crate::dapp_multisig::MULTISIG_DAPP_FILE,
    ]
    .into_iter()
    .try_for_each(|file| remove(dir, file))
}

/// Removes `file` and any interrupted write of it.
pub fn remove(dir: &Path, file: &str) -> Result<(), CoreError> {
    for name in [file.to_string(), format!("{file}.tmp")] {
        match fs::remove_file(dir.join(&name)) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                return Err(CoreError::Storage {
                    reason: format!("{file} not removed"),
                })
            }
            _ => {}
        }
    }
    Ok(())
}

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Preferences {
    backup_pending: bool,
    /// Networks whose refused RPC override was dropped on load: their explorer fallback stays off
    /// by default, as the extension pins `explorerFallback` off (`withCanonicalEndpoints`).
    /// Written only once one exists, so an older build still reads the file.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    explorer_fallback_off: BTreeSet<String>,
    groups: Vec<StoredGroup>,
    /// Absent from files written before hiding existed.
    #[serde(default)]
    hidden_account_ids: Vec<String>,
    labels: BTreeMap<String, String>,
    /// `rpcOverrides`, as files written before audit L1 kept them in clear. Read only to keep
    /// those networks' explorer fallback off; never honoured, never written (the overrides are
    /// sealed, `rpc_override::OVERRIDES_FILE`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    rpc_overrides: BTreeMap<String, String>,
    version: u32,
}

/// Writes `payload`'s preferences.
pub(crate) fn save_preferences(dir: &Path, payload: &VaultPayload) -> Result<(), CoreError> {
    let preferences = Preferences {
        backup_pending: payload.backup_pending,
        explorer_fallback_off: payload.explorer_fallback_off.clone(),
        groups: payload.groups.clone(),
        hidden_account_ids: payload.hidden_account_ids.clone(),
        labels: payload.labels.clone(),
        rpc_overrides: BTreeMap::new(),
        version: 1,
    };
    write(dir, PREFERENCES, &preferences)
}

/// Writes the preferences if they moved since `before`, and with them the sealed RPC overrides if
/// those moved. The preferences go first and carry `explorerFallbackOff`, so the pin of an
/// override dropped on load outlives the sealed write that forgets it.
pub(crate) fn save_changed(
    dir: &Path,
    session: &Session,
    before: &PayloadSnapshot,
) -> Result<(), CoreError> {
    let payload = &session.payload;
    let overrides = payload.overrides_changed(before);
    if overrides || payload.preferences_changed(before) {
        save_preferences(dir, payload)?;
    }
    if overrides {
        rpc_override::save(dir, session.side_key(), &payload.rpc_overrides)?;
    }
    Ok(())
}

/// Loads the preferences, and the RPC overrides sealed under `key`, into an opened `payload`;
/// none on disk means none set. The vault and this file are written one after the other, so a
/// label, group member or hidden id naming an account the vault does not hold is dropped.
///
/// Only the sealed overrides are honoured (audit L1). A network the plaintext file names with
/// another endpoint (a file from before L1, or one edited on disk) keeps its explorer fallback
/// off, so dropping an override the person set never hands their addresses to a third party;
/// a sealed file that cannot be opened is no override on any network, every fallback kept off.
/// A sealed override on a bundled network that `rpc_override::is_rpc_url` now refuses is
/// dropped the same way (a tightened grammar must not lock the person out, as the extension's
/// `normalizeStoredServiceUrl` drops one). Anything else invalid (a repeated hidden id, as the
/// extension's `isHiddenAccountIds`, a sealed override on an unknown network) fails closed.
pub(crate) fn load_preferences(
    dir: &Path,
    payload: &mut VaultPayload,
    key: SideKey<'_>,
) -> Result<(), CoreError> {
    let preferences = read::<Preferences>(dir, PREFERENCES)?;
    if preferences
        .as_ref()
        .is_some_and(|stored| stored.version != 1)
    {
        return Err(unreadable(PREFERENCES));
    }
    let preferences = preferences.unwrap_or_default();
    let held = |id: &String| payload.record(id).is_some();
    let labels = preferences
        .labels
        .into_iter()
        .filter(|(id, _)| held(id))
        .collect();
    let mut groups = preferences.groups;
    for group in &mut groups {
        group.account_ids.retain(held);
    }
    let mut hidden = preferences.hidden_account_ids;
    hidden.retain(held);
    payload.backup_pending = preferences.backup_pending;
    payload.hidden_account_ids = hidden;
    payload.labels = labels;
    payload.groups = groups;
    let mut fallback_off = preferences.explorer_fallback_off;
    let mut overrides = rpc_override::load(dir, key).unwrap_or_else(|| {
        let bundled = networks::all().iter();
        fallback_off.extend(bundled.map(|info| info.network.catalog_id().to_string()));
        BTreeMap::new()
    });
    for (network, url) in preferences.rpc_overrides {
        if NetworkId::from_catalog_id(&network).is_some() && overrides.get(&network) != Some(&url) {
            fallback_off.insert(network);
        }
    }
    overrides.retain(|network, url| {
        let refused =
            NetworkId::from_catalog_id(network).is_some() && !rpc_override::is_rpc_url(url);
        if refused {
            fallback_off.insert(network.clone());
        }
        !refused
    });
    payload.explorer_fallback_off = fallback_off;
    payload.rpc_overrides = overrides;
    account_store::check_consistent(payload).map_err(|_| unreadable(PREFERENCES))
}
