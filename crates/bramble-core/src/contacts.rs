//! The address book (`contacts.json`), stored as the extension's `AddressBookEntry` values: a
//! padded canonical address, an id of `<networkId>:<address>`, a trimmed 1–64 character label, and
//! optional public signer and coordination keys. Coordination trusts only saved contacts, so this
//! file is what decides whose gift wraps can count as co-signer updates.
//!
//! Departure (audit L1): the extension keeps its address book in clear; mobile seals the file
//! under the vault's data key, so a local writer cannot swap a saved payee's address or add a
//! trusted co-signer, and only an unlocked wallet reads it. A file that does not open (one
//! written in clear before L1, another vault's, an edited one) is never honoured: it reads as an
//! empty address book, as a deleted file would (which a local writer could always do), so it
//! neither blocks a send's recipient check nor adds anyone, and the next save replaces it.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::contact_card::{canonical_address, js_trim, lenient_hex_felt};
use crate::networks::NetworkId;
use crate::public_store::{self, Sealed, SideKey};
use crate::{felt, nostr, CoreError};
use wallet_core::dapp::sign_rows::moves_or_hides_text;

/// The extension's address book has no count limit; mobile bounds the file.
const MAX_CONTACTS: usize = 200;
const SCOPE: &str = "bramble.contacts.v1";

/// A saved contact; every field is public.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Contact {
    pub id: String,
    pub label: String,
    pub network: NetworkId,
    pub address: String,
    pub public_key_x: Option<String>,
    pub nostr_public_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Entry {
    pub address: String,
    pub id: String,
    pub label: String,
    pub network_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nostr_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_x: Option<String>,
}

#[derive(Serialize)]
struct File {
    version: u32,
    entries: Vec<Entry>,
}

fn invalid() -> CoreError {
    CoreError::InvalidInput {
        reason: "invalid address book entry".into(),
    }
}

/// The catalog id the extension stores for a network.
pub fn network_catalog_id(network: NetworkId) -> &'static str {
    network.catalog_id()
}

/// The network for a stored catalog id.
pub fn network_from_catalog_id(id: &str) -> Option<NetworkId> {
    [NetworkId::Mainnet, NetworkId::Sepolia]
        .into_iter()
        .find(|network| network.catalog_id() == id)
}

/// `isLabel`: 1–64 UTF-16 code units once trimmed, and (mobile's addition, audit L13) none of
/// the controls, bidi or zero-width characters that could make one contact read as another.
pub fn is_label(value: &str) -> bool {
    let trimmed = js_trim(value);
    (1..=64).contains(&nostr::utf16_length(trimmed)) && !trimmed.chars().any(moves_or_hides_text)
}

/// `isAddressBookEntry`, including the derived id and strict canonical spellings.
fn is_entry(entry: &Entry) -> bool {
    network_from_catalog_id(&entry.network_id).is_some()
        && canonical_address(&entry.address).as_deref() == Some(entry.address.as_str())
        && is_label(&entry.label)
        && entry.id == format!("{}:{}", entry.network_id, entry.address)
        && entry
            .nostr_public_key
            .as_deref()
            .is_none_or(nostr::is_public_key)
        && entry.public_key_x.as_deref().is_none_or(|key| {
            felt::parse_non_zero(key).is_some_and(|value| felt::canonical(&value) == key)
        })
}

/// The file as read: an entry is checked on its own, so one bad entry cannot hide the rest.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    version: u32,
    entries: Vec<serde_json::Value>,
}

/// Every valid stored entry, the first of each id, at most `MAX_CONTACTS`. An entry that fails the
/// rules is dropped, as the activity log drops one (audit L12; the extension refuses the whole
/// preferences record instead); dropping only narrows whom coordination trusts. A file that is not
/// a version-1 address book still fails closed.
pub(crate) fn load(dir: &Path, key: SideKey<'_>) -> Result<Vec<Entry>, CoreError> {
    let Sealed::Opened(file) =
        public_store::read_sealed::<Stored>(dir, public_store::CONTACTS, key, SCOPE)?
    else {
        return Ok(Vec::new());
    };
    if file.version != 1 {
        return Err(CoreError::Storage {
            reason: format!("{} unreadable", public_store::CONTACTS),
        });
    }
    let mut entries: Vec<Entry> = Vec::new();
    for value in file.entries {
        let Ok(entry) = serde_json::from_value::<Entry>(value) else {
            continue;
        };
        if is_entry(&entry) && entries.iter().all(|other| other.id != entry.id) {
            entries.push(entry);
        }
    }
    entries.truncate(MAX_CONTACTS);
    Ok(entries)
}

fn store(dir: &Path, key: SideKey<'_>, entries: Vec<Entry>) -> Result<(), CoreError> {
    public_store::write_sealed(
        dir,
        public_store::CONTACTS,
        key,
        SCOPE,
        &File {
            version: 1,
            entries,
        },
    )
}

/// The public projection handed to the UI.
pub fn view(entry: &Entry) -> Option<Contact> {
    Some(Contact {
        id: entry.id.clone(),
        label: entry.label.clone(),
        network: network_from_catalog_id(&entry.network_id)?,
        address: entry.address.clone(),
        public_key_x: entry.public_key_x.clone(),
        nostr_public_key: entry.nostr_public_key.clone(),
    })
}

/// Contacts on one network, in saved order.
pub(crate) fn list(
    dir: &Path,
    key: SideKey<'_>,
    network: NetworkId,
) -> Result<Vec<Contact>, CoreError> {
    Ok(load(dir, key)?
        .iter()
        .filter(|entry| entry.network_id == network_catalog_id(network))
        .filter_map(view)
        .collect())
}

/// `saveAddress`: canonicalises, validates, and keeps previously saved keys a re-save omits.
pub(crate) fn save(
    dir: &Path,
    key: SideKey<'_>,
    network: NetworkId,
    label: &str,
    address: &str,
    public_key_x: Option<&str>,
    nostr_public_key: Option<&str>,
) -> Result<Contact, CoreError> {
    let address = canonical_address(address).ok_or_else(invalid)?;
    let public_key_x = match public_key_x.map(js_trim).filter(|key| !key.is_empty()) {
        Some(key) => Some(felt::canonical(&lenient_hex_felt(key).ok_or_else(invalid)?)),
        None => None,
    };
    let nostr_public_key = nostr_public_key.map(js_trim).filter(|key| !key.is_empty());
    if nostr_public_key.is_some_and(|key| !nostr::is_public_key(key)) {
        return Err(invalid());
    }
    let network_id = network_catalog_id(network);
    let mut entry = Entry {
        id: format!("{network_id}:{address}"),
        address,
        label: js_trim(label).to_string(),
        network_id: network_id.to_string(),
        nostr_public_key: nostr_public_key.map(str::to_string),
        public_key_x,
    };
    if !is_entry(&entry) {
        return Err(invalid());
    }
    let mut entries = load(dir, key)?;
    if let Some(previous) = entries.iter().find(|stored| stored.id == entry.id) {
        entry.nostr_public_key = entry
            .nostr_public_key
            .or_else(|| previous.nostr_public_key.clone());
        entry.public_key_x = entry.public_key_x.or_else(|| previous.public_key_x.clone());
    } else if entries.len() >= MAX_CONTACTS {
        return Err(CoreError::InvalidInput {
            reason: "address book is full".into(),
        });
    }
    entries.retain(|stored| stored.id != entry.id);
    entries.push(entry.clone());
    store(dir, key, entries)?;
    view(&entry).ok_or_else(invalid)
}

/// Removes one contact by id; removing an unknown id is not an error.
pub(crate) fn remove(dir: &Path, key: SideKey<'_>, id: &str) -> Result<(), CoreError> {
    let mut entries = load(dir, key)?;
    let before = entries.len();
    entries.retain(|entry| entry.id != id);
    if entries.len() != before {
        store(dir, key, entries)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: SideKey<'static> = SideKey {
        dek: &[7; 32],
        lineage: "0123456789abcdef0123456789abcdef",
    };

    fn read(dir: &Path) -> serde_json::Value {
        match public_store::read_sealed(dir, public_store::CONTACTS, KEY, SCOPE).unwrap() {
            Sealed::Opened(file) => file,
            _ => panic!("not sealed under KEY"),
        }
    }

    fn write(dir: &Path, file: &serde_json::Value) {
        public_store::write_sealed(dir, public_store::CONTACTS, KEY, SCOPE, file).unwrap();
    }

    #[test]
    fn saves_canonical_entries_and_keeps_keys_on_resave() {
        let dir = tempfile::tempdir().unwrap();
        let saved = save(
            dir.path(),
            KEY,
            NetworkId::Sepolia,
            "  Ada ",
            "0xABC ",
            Some("0x0456"),
            Some(&"11".repeat(32)),
        )
        .unwrap();
        assert_eq!(saved.label, "Ada");
        assert_eq!(saved.address, format!("0x{}abc", "0".repeat(61)));
        assert_eq!(saved.id, format!("SN_SEPOLIA:{}", saved.address));
        assert_eq!(saved.public_key_x.as_deref(), Some("0x456"));
        let resaved = save(
            dir.path(),
            KEY,
            NetworkId::Sepolia,
            "Ada L",
            "0xabc",
            None,
            None,
        )
        .unwrap();
        assert_eq!(resaved.public_key_x.as_deref(), Some("0x456"));
        assert_eq!(resaved.nostr_public_key, saved.nostr_public_key);
        assert_eq!(list(dir.path(), KEY, NetworkId::Sepolia).unwrap().len(), 1);
        assert!(list(dir.path(), KEY, NetworkId::Mainnet)
            .unwrap()
            .is_empty());
        remove(dir.path(), KEY, &saved.id).unwrap();
        assert!(list(dir.path(), KEY, NetworkId::Sepolia)
            .unwrap()
            .is_empty());
    }

    // Audit L12: a bad or repeated entry is dropped; the rest list, save and remove as before.
    #[test]
    fn one_bad_entry_is_dropped_not_the_whole_address_book() {
        let dir = tempfile::tempdir().unwrap();
        let saved = save(
            dir.path(),
            KEY,
            NetworkId::Sepolia,
            "Rent",
            "0x1",
            None,
            None,
        )
        .unwrap();
        let mut file = read(dir.path());
        let good = file["entries"][0].clone();
        let mut renamed = good.clone();
        renamed["label"] = "Second".into();
        let entries = file["entries"].as_array_mut().unwrap();
        entries.push(serde_json::json!({
            "address": "0x02", "id": "SN_SEPOLIA:0x02", "label": "x", "networkId": "SN_SEPOLIA"
        }));
        entries.push(serde_json::json!({ "unknown": 1 }));
        entries.push(renamed);
        write(dir.path(), &file);
        let listed = list(dir.path(), KEY, NetworkId::Sepolia).unwrap();
        assert_eq!(listed, vec![saved.clone()]);
        save(
            dir.path(),
            KEY,
            NetworkId::Sepolia,
            "New",
            "0x3",
            None,
            None,
        )
        .unwrap();
        assert_eq!(list(dir.path(), KEY, NetworkId::Sepolia).unwrap().len(), 2);
        remove(dir.path(), KEY, &saved.id).unwrap();
        assert_eq!(list(dir.path(), KEY, NetworkId::Sepolia).unwrap().len(), 1);
        assert!(!read(dir.path()).to_string().contains("0x02"));
    }

    #[test]
    fn refuses_invalid_input_and_invalid_files() {
        let dir = tempfile::tempdir().unwrap();
        assert!(save(dir.path(), KEY, NetworkId::Sepolia, " ", "0x1", None, None).is_err());
        assert!(save(dir.path(), KEY, NetworkId::Sepolia, "a", "0x0", None, None).is_err());
        assert!(save(
            dir.path(),
            KEY,
            NetworkId::Sepolia,
            "a",
            "0x1",
            None,
            Some("0x11")
        )
        .is_err());
        assert!(save(
            dir.path(),
            KEY,
            NetworkId::Sepolia,
            &"x".repeat(65),
            "0x1",
            None,
            None
        )
        .is_err());
        for label in [
            "\u{202e}KRTS",
            "a\u{200b}b",
            "\u{200f}\u{200e}",
            "STRK\u{2066}",
            "a\u{7}",
        ] {
            assert!(save(
                dir.path(),
                KEY,
                NetworkId::Sepolia,
                label,
                "0x1",
                None,
                None
            )
            .is_err());
        }
        write(
            dir.path(),
            &serde_json::json!({"version": 2, "entries": []}),
        );
        assert!(matches!(
            list(dir.path(), KEY, NetworkId::Sepolia),
            Err(CoreError::Storage { .. })
        ));
        write(
            dir.path(),
            &serde_json::json!({"version": 1, "entries": [], "x": 1}),
        );
        assert!(list(dir.path(), KEY, NetworkId::Sepolia).is_err());
    }

    // Audit L1: only a file sealed under this vault's key is honoured. One in clear (as written
    // before L1, or by a local writer) or sealed under another key reads as no contacts; a save
    // replaces it.
    #[test]
    fn a_swapped_address_book_is_not_honoured() {
        let dir = tempfile::tempdir().unwrap();
        let saved = save(
            dir.path(),
            KEY,
            NetworkId::Sepolia,
            "Rent",
            "0x1",
            None,
            None,
        )
        .unwrap();
        let path = dir.path().join(public_store::CONTACTS);
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(!on_disk.contains("Rent") && !on_disk.contains(&saved.address));
        let swapped = serde_json::json!({"version": 1, "entries": [{
            "address": saved.address.replace("01", "02"), "id": saved.id.replace("01", "02"),
            "label": "Rent", "networkId": "SN_SEPOLIA",
        }]});
        std::fs::write(&path, swapped.to_string()).unwrap();
        assert!(list(dir.path(), KEY, NetworkId::Sepolia)
            .unwrap()
            .is_empty());
        let other = SideKey {
            dek: &[8; 32],
            ..KEY
        };
        public_store::write_sealed(dir.path(), public_store::CONTACTS, other, SCOPE, &swapped)
            .unwrap();
        assert!(load(dir.path(), KEY).unwrap().is_empty());
        let resaved = save(
            dir.path(),
            KEY,
            NetworkId::Sepolia,
            "Rent",
            "0x1",
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            list(dir.path(), KEY, NetworkId::Sepolia).unwrap(),
            vec![resaved]
        );
        // Junk that is not JSON reads as no address book too, and a save replaces it.
        std::fs::write(&path, "x").unwrap();
        assert!(load(dir.path(), KEY).unwrap().is_empty());
        save(
            dir.path(),
            KEY,
            NetworkId::Sepolia,
            "Rent",
            "0x1",
            None,
            None,
        )
        .unwrap();
        assert_eq!(list(dir.path(), KEY, NetworkId::Sepolia).unwrap().len(), 1);
    }
}
