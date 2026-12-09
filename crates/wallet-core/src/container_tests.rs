use super::*;

#[test]
fn a_container_seals_the_current_version_and_opens_only_under_its_dek() {
    let key = SealingKey::from_parts("fixture passphrase", [1; 16], &"ef".repeat(16));
    let dek = [3u8; 32];
    let file = seal_new(&key, &dek, 5, b"{}", &Randomness::draw().unwrap()).unwrap();
    assert_eq!(file.version, 5);
    assert_eq!(file.open_payload(&dek).unwrap().as_slice(), b"{}");
    let (opened, reopened) = file.open_dek("fixture passphrase").unwrap();
    assert_eq!(*opened, dek);
    assert_eq!(*file.open_dek_with(&reopened).unwrap(), dek);
    assert!(matches!(
        file.open_dek("wrong passphrase"),
        Err(Error::WrongPassword)
    ));
    assert!(file.open_payload(&[4u8; 32]).is_err());
}

#[test]
fn a_payload_is_resealed_only_under_the_dek_the_slots_wrap() {
    let key = SealingKey::from_parts("fixture passphrase", [1; 16], &"ef".repeat(16));
    let dek = [3u8; 32];
    let file = seal_new(&key, &dek, 4, b"{}", &Randomness::draw().unwrap()).unwrap();
    assert!(matches!(
        file.with_payload(&[4u8; 32], 5, b"{}"),
        Err(Error::InvalidInput { .. })
    ));
    assert!(matches!(
        file.seal_biometric(&[4u8; 32], &[9; 32], String::new()),
        Err(Error::InvalidInput { .. })
    ));
    let upgraded = file.with_payload(&dek, 5, b"[]").unwrap();
    let (opened, _) = upgraded.open_dek("fixture passphrase").unwrap();
    assert_eq!(upgraded.open_payload(&opened).unwrap().as_slice(), b"[]");
}

#[test]
fn only_known_container_versions_parse() {
    let key = SealingKey::from_parts("fixture passphrase", [1; 16], &"ef".repeat(16));
    let file = seal_new(&key, &[3u8; 32], 5, b"{}", &Randomness::draw().unwrap()).unwrap();
    for (version, ok) in [
        (1, false),
        (2, true),
        (3, true),
        (4, true),
        (5, true),
        (6, false),
    ] {
        let text = serde_json::to_string(&VaultFile {
            version,
            ..file.clone()
        })
        .unwrap();
        assert_eq!(parse(&text, 5).is_ok(), ok, "container version {version}");
    }
}

#[test]
fn the_biometric_slot_is_bound_to_its_lineage_and_id() {
    let key = SealingKey::from_parts("fixture passphrase", [1; 16], &"ef".repeat(16));
    let dek = [3u8; 32];
    let mut file = seal_new(&key, &dek, 5, b"{}", &Randomness::draw().unwrap()).unwrap();
    let slot = file.seal_biometric(&dek, &[9; 32], String::new()).unwrap();
    file.biometric_slot = Some(slot.clone());
    assert_eq!(*file.open_biometric(&[9; 32]).unwrap(), dek);
    let mut renamed = file.clone();
    renamed.biometric_slot = Some(BiometricSlot {
        id: "00".repeat(16),
        ..slot
    });
    assert!(matches!(
        renamed.open_biometric(&[9; 32]),
        Err(Error::BiometricInvalidated)
    ));
    let relined = VaultFile {
        lineage: "00".repeat(16),
        ..file
    };
    assert!(matches!(
        relined.open_biometric(&[9; 32]),
        Err(Error::BiometricInvalidated)
    ));
}

#[test]
fn a_container_round_trips_through_storage() {
    let storage = crate::host::testing::Memory::default();
    assert!(read(&storage, "vault.json", 5).unwrap().is_none());
    let key = SealingKey::from_parts("fixture passphrase", [1; 16], &"ef".repeat(16));
    let file = seal_new(&key, &[3u8; 32], 5, b"{}", &Randomness::draw().unwrap()).unwrap();
    write(&storage, "vault.json", &file).unwrap();
    let Some(StoredVault::Container(stored)) = read(&storage, "vault.json", 5).unwrap() else {
        panic!("expected a container");
    };
    assert_eq!(*stored, file);
    assert!(read(&storage, "vault.json", 4).is_err());
}

#[test]
fn a_generation_is_bound_to_the_payload_and_an_older_file_is_refused() {
    let storage = crate::host::testing::Memory::default();
    let key = SealingKey::from_parts("fixture passphrase", [1; 16], &"ef".repeat(16));
    let dek = [3u8; 32];
    let first = seal_new(&key, &dek, 5, b"{}", &Randomness::draw().unwrap()).unwrap();
    assert_eq!(first.generation(), 0);
    let text = serde_json::to_string(&first).unwrap();
    assert!(!text.contains("generation"), "a counter-less file stays so");
    check_generation(&storage, "side", &first).unwrap();
    let second = first.with_payload(&dek, 5, b"[]").unwrap();
    assert_eq!(second.generation(), 1);
    // The generation can be neither stripped nor raised without the DEK.
    for forged in [None, Some(2)] {
        let forged = VaultFile {
            generation: forged,
            ..second.clone()
        };
        assert!(forged.open_payload(&dek).is_err());
    }
    // A crash after the vault write, before the side record: the newer file opens and raises it.
    check_generation(&storage, "side", &second).unwrap();
    assert_eq!(
        check_generation(&storage, "side", &first),
        Err(Error::storage("vault is older than the last one written"))
    );
    // The record never goes back; another wallet's record, or a garbled one, reads as none.
    record_generation(&storage, "side", &first).unwrap();
    assert!(check_generation(&storage, "side", &first).is_err());
    let other = VaultFile {
        lineage: "00".repeat(16),
        ..first.clone()
    };
    check_generation(&storage, "side", &other).unwrap();
    assert!(check_generation(&storage, "side", &first).is_err());
    storage.write("side", b"junk").unwrap();
    check_generation(&storage, "side", &first).unwrap();
}

/// A store whose every read and write fails.
struct Broken;

impl Storage for Broken {
    fn read(&self, _: &str) -> Result<Option<Vec<u8>>, Error> {
        Err(Error::storage("read"))
    }
    fn write(&self, _: &str, _: &[u8]) -> Result<(), Error> {
        Err(Error::storage("write"))
    }
    fn rename(&self, _: &str, _: &str) -> Result<(), Error> {
        Err(Error::storage("rename"))
    }
}

#[test]
fn a_side_record_that_cannot_be_read_or_written_never_shuts_a_current_vault() {
    let key = SealingKey::from_parts("fixture passphrase", [1; 16], &"ef".repeat(16));
    let dek = [3u8; 32];
    let file = seal_new(&key, &dek, 5, b"{}", &Randomness::draw().unwrap()).unwrap();
    let file = file.with_payload(&dek, 5, b"[]").unwrap();
    check_generation(&Broken, "side", &file).unwrap();
}
