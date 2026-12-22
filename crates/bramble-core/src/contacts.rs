//! The address book (`contacts.json`), stored as the extension's `AddressBookEntry` values: a
//! padded canonical address, an id of `<networkId>:<address>`, a trimmed 1–64 character label, and
//! optional public signer and coordination keys. Coordination trusts only saved contacts, so this
//! file is what decides whose gift wraps can count as co-signer updates.

use std::path::Path;
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};

use crate::contact_card::{canonical_address, js_trim, lenient_hex_felt};
use crate::networks::NetworkId;
use crate::{felt, nostr, public_store, CoreError};
use wallet_core::dapp::sign_rows::moves_or_hides_text;
use wallet_core::js::felt::same_felt;

/// The extension's address book has no count limit; mobile bounds the file.
const MAX_CONTACTS: usize = 200;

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

/// Serialises every read-check-write of the address book, so two saves racing on one contact
/// cannot each pass the key check and the later silently replace the earlier's key.
static WRITE: Mutex<()> = Mutex::new(());

fn write_lock() -> std::sync::MutexGuard<'static, ()> {
    WRITE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `CONTACT_KEYS_CHANGED`: a save would replace a stored contact's signer or coordination key.
const CONTACT_KEYS_CHANGED: &str = "Contact keys changed";

/// `contactKeysChange` (Sherlock 258): whether saving `incoming` over `previous` would replace a
/// key `previous` holds with a different one. The multisig flow trusts these keys, so a card for
/// a known address must not swap them under the label the user trusts; replacing one takes
/// removing the contact first. An omitted key, or one `previous` lacks, does not count.
fn contact_keys_change(previous: &Entry, incoming: &Entry) -> bool {
    let signer = matches!(
        (&previous.public_key_x, &incoming.public_key_x),
        (Some(stored), Some(new)) if !same_felt(stored, new)
    );
    let coordination = matches!(
        (&previous.nostr_public_key, &incoming.nostr_public_key),
        (Some(stored), Some(new)) if !stored.eq_ignore_ascii_case(new)
    );
    signer || coordination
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
pub fn load(dir: &Path) -> Result<Vec<Entry>, CoreError> {
    let Some(file) = public_store::read::<Stored>(dir, public_store::CONTACTS)? else {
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

fn store(dir: &Path, entries: Vec<Entry>) -> Result<(), CoreError> {
    public_store::write(
        dir,
        public_store::CONTACTS,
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
pub fn list(dir: &Path, network: NetworkId) -> Result<Vec<Contact>, CoreError> {
    Ok(load(dir)?
        .iter()
        .filter(|entry| entry.network_id == network_catalog_id(network))
        .filter_map(view)
        .collect())
}

/// `saveAddress`: canonicalises, validates, refuses a re-save that would change a stored key
/// ([`CONTACT_KEYS_CHANGED`]), and keeps previously saved keys a re-save omits.
pub fn save(
    dir: &Path,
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
    let _write = write_lock();
    let mut entries = load(dir)?;
    if let Some(previous) = entries.iter().find(|stored| stored.id == entry.id) {
        if contact_keys_change(previous, &entry) {
            return Err(CoreError::InvalidInput {
                reason: CONTACT_KEYS_CHANGED.into(),
            });
        }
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
    store(dir, entries)?;
    view(&entry).ok_or_else(invalid)
}

/// Removes one contact by id; removing an unknown id is not an error.
pub fn remove(dir: &Path, id: &str) -> Result<(), CoreError> {
    let _write = write_lock();
    let mut entries = load(dir)?;
    let before = entries.len();
    entries.retain(|entry| entry.id != id);
    if entries.len() != before {
        store(dir, entries)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_canonical_entries_and_keeps_keys_on_resave() {
        let dir = tempfile::tempdir().unwrap();
        let saved = save(
            dir.path(),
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
        let resaved = save(dir.path(), NetworkId::Sepolia, "Ada L", "0xabc", None, None).unwrap();
        assert_eq!(resaved.public_key_x.as_deref(), Some("0x456"));
        assert_eq!(resaved.nostr_public_key, saved.nostr_public_key);
        assert_eq!(list(dir.path(), NetworkId::Sepolia).unwrap().len(), 1);
        assert!(list(dir.path(), NetworkId::Mainnet).unwrap().is_empty());
        remove(dir.path(), &saved.id).unwrap();
        assert!(list(dir.path(), NetworkId::Sepolia).unwrap().is_empty());
    }

    // Audit L12: a bad or repeated entry is dropped; the rest list, save and remove as before.
    #[test]
    fn one_bad_entry_is_dropped_not_the_whole_address_book() {
        let dir = tempfile::tempdir().unwrap();
        let saved = save(dir.path(), NetworkId::Sepolia, "Rent", "0x1", None, None).unwrap();
        let path = dir.path().join("contacts.json");
        let mut file: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let good = file["entries"][0].clone();
        let mut renamed = good.clone();
        renamed["label"] = "Second".into();
        let entries = file["entries"].as_array_mut().unwrap();
        entries.push(serde_json::json!({
            "address": "0x02", "id": "SN_SEPOLIA:0x02", "label": "x", "networkId": "SN_SEPOLIA"
        }));
        entries.push(serde_json::json!({ "unknown": 1 }));
        entries.push(renamed);
        std::fs::write(&path, file.to_string()).unwrap();
        let listed = list(dir.path(), NetworkId::Sepolia).unwrap();
        assert_eq!(listed, vec![saved.clone()]);
        save(dir.path(), NetworkId::Sepolia, "New", "0x3", None, None).unwrap();
        assert_eq!(list(dir.path(), NetworkId::Sepolia).unwrap().len(), 2);
        remove(dir.path(), &saved.id).unwrap();
        assert_eq!(list(dir.path(), NetworkId::Sepolia).unwrap().len(), 1);
        assert!(!std::fs::read_to_string(&path).unwrap().contains("0x02"));
    }

    #[test]
    fn refuses_invalid_input_and_invalid_files() {
        let dir = tempfile::tempdir().unwrap();
        assert!(save(dir.path(), NetworkId::Sepolia, " ", "0x1", None, None).is_err());
        assert!(save(dir.path(), NetworkId::Sepolia, "a", "0x0", None, None).is_err());
        assert!(save(
            dir.path(),
            NetworkId::Sepolia,
            "a",
            "0x1",
            None,
            Some("0x11")
        )
        .is_err());
        assert!(save(
            dir.path(),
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
            assert!(save(dir.path(), NetworkId::Sepolia, label, "0x1", None, None).is_err());
        }
        std::fs::write(
            dir.path().join("contacts.json"),
            r#"{"version":2,"entries":[]}"#,
        )
        .unwrap();
        assert!(matches!(
            list(dir.path(), NetworkId::Sepolia),
            Err(CoreError::Storage { .. })
        ));
        std::fs::write(
            dir.path().join("contacts.json"),
            r#"{"version":1,"entries":[],"x":1}"#,
        )
        .unwrap();
        assert!(list(dir.path(), NetworkId::Sepolia).is_err());
    }

    /// `preferences-contact-keys.test.ts`: a contact saved with both keys on mainnet.
    fn with_contact(dir: &Path) {
        save(
            dir,
            NetworkId::Mainnet,
            "Ada",
            "0x123",
            Some("0xabc"),
            Some(&"a".repeat(64)),
        )
        .unwrap();
    }

    fn stored(dir: &Path) -> Contact {
        list(dir, NetworkId::Mainnet).unwrap().remove(0)
    }

    fn refused(result: Result<Contact, CoreError>) -> bool {
        matches!(result, Err(CoreError::InvalidInput { reason }) if reason == CONTACT_KEYS_CHANGED)
    }

    #[test]
    fn refuses_a_different_coordination_key_and_keeps_the_stored_one() {
        let dir = tempfile::tempdir().unwrap();
        with_contact(dir.path());
        let other = "b".repeat(64);
        let result = save(
            dir.path(),
            NetworkId::Mainnet,
            "Ada",
            "0x123",
            Some("0xabc"),
            Some(&other),
        );
        assert!(refused(result));
        assert_eq!(stored(dir.path()).nostr_public_key, Some("a".repeat(64)));
    }

    #[test]
    fn refuses_a_different_signer_key_and_keeps_the_stored_one() {
        let dir = tempfile::tempdir().unwrap();
        with_contact(dir.path());
        let result = save(
            dir.path(),
            NetworkId::Mainnet,
            "Ada",
            "0x123",
            Some("0xdef"),
            None,
        );
        assert!(refused(result));
        assert_eq!(stored(dir.path()).public_key_x.as_deref(), Some("0xabc"));
    }

    #[test]
    fn still_relabels_and_keeps_keys_the_save_omits() {
        let dir = tempfile::tempdir().unwrap();
        with_contact(dir.path());
        save(
            dir.path(),
            NetworkId::Mainnet,
            "Ada (work)",
            "0x123",
            None,
            None,
        )
        .unwrap();
        let contact = stored(dir.path());
        assert_eq!(contact.label, "Ada (work)");
        assert_eq!(contact.nostr_public_key, Some("a".repeat(64)));
        assert_eq!(contact.public_key_x.as_deref(), Some("0xabc"));
    }

    #[test]
    fn accepts_the_same_keys_however_spelled() {
        let dir = tempfile::tempdir().unwrap();
        with_contact(dir.path());
        let padded = format!("0x{}abc", "0".repeat(10));
        let nostr = "a".repeat(64);
        save(
            dir.path(),
            NetworkId::Mainnet,
            "Ada",
            "0x123",
            Some(&padded),
            Some(&nostr),
        )
        .unwrap();
        assert_eq!(stored(dir.path()).label, "Ada");
    }

    #[test]
    fn adds_a_key_the_contact_lacked() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), NetworkId::Mainnet, "Ada", "0x123", None, None).unwrap();
        with_contact(dir.path());
        let contact = stored(dir.path());
        assert_eq!(contact.nostr_public_key, Some("a".repeat(64)));
        assert_eq!(contact.public_key_x.as_deref(), Some("0xabc"));
    }

    #[test]
    fn replaces_keys_after_the_contact_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        with_contact(dir.path());
        remove(dir.path(), &stored(dir.path()).id).unwrap();
        let other = "b".repeat(64);
        save(
            dir.path(),
            NetworkId::Mainnet,
            "Ada",
            "0x123",
            None,
            Some(&other),
        )
        .unwrap();
        assert_eq!(stored(dir.path()).nostr_public_key, Some(other));
    }
}
