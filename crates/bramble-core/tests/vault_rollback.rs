//! Audit L2: an older copy of this wallet's `vault.json` put back over a newer one is refused at
//! unlock, against the vault's generation and its side record (`vault-generation.json`). A vault
//! with no generation (the extension's fixtures, every vault before this) opens as generation 0.
#![cfg(feature = "testing")]

use crate::common;

use bramble_core::testing::seal_container_vault;
use bramble_core::{CoreError, NetworkId, WalletStatus};
use common::{core, PASSWORD};
use serde_json::Value;

fn read(dir: &tempfile::TempDir, name: &str) -> Vec<u8> {
    std::fs::read(dir.path().join(name)).unwrap()
}

fn generation(dir: &tempfile::TempDir) -> Value {
    serde_json::from_slice::<Value>(&read(dir, "vault.json")).unwrap()["generation"].clone()
}

fn rolled_back(result: Result<(), CoreError>) -> bool {
    matches!(result, Err(CoreError::Storage { reason }) if reason == "vault is older than the last one written")
}

#[test]
fn an_older_copy_put_back_is_refused_and_a_normal_reopen_is_not() {
    let (dir, _clock, core) = core();
    core.create_wallet(PASSWORD.into(), 12).unwrap();
    assert_eq!(generation(&dir), Value::Null);
    let older = read(&dir, "vault.json");
    core.add_regular_account(NetworkId::Mainnet).unwrap();
    assert_eq!(generation(&dir), 1);
    core.lock();
    core.unlock(PASSWORD.into()).unwrap();
    core.lock();

    std::fs::write(dir.path().join("vault.json"), &older).unwrap();
    assert!(rolled_back(core.unlock(PASSWORD.into())));
    assert_eq!(core.status(), WalletStatus::Locked);
    // The way out: delete the wallet (it proves the password only) and import the phrase again.
    core.delete_wallet(PASSWORD.into()).unwrap();
    assert!(!dir.path().join("vault-generation.json").exists());
    core.create_wallet(PASSWORD.into(), 12).unwrap();
}

#[test]
fn a_crash_between_the_vault_and_its_side_record_never_locks_the_owner_out() {
    let (dir, _clock, core) = core();
    core.create_wallet(PASSWORD.into(), 12).unwrap();
    let older = read(&dir, "vault.json");
    core.add_regular_account(NetworkId::Mainnet).unwrap();
    let record = read(&dir, "vault-generation.json");
    core.add_regular_account(NetworkId::Mainnet).unwrap();
    assert_eq!(generation(&dir), 2);
    core.lock();
    // The vault reached generation 2, its side record stayed at 1: it opens and raises it.
    std::fs::write(dir.path().join("vault-generation.json"), &record).unwrap();
    core.unlock(PASSWORD.into()).unwrap();
    let raised: Value = serde_json::from_slice(&read(&dir, "vault-generation.json")).unwrap();
    assert_eq!(raised["generation"], 2);
    core.lock();
    std::fs::write(dir.path().join("vault.json"), &older).unwrap();
    assert!(rolled_back(core.unlock(PASSWORD.into())));
}

#[test]
fn a_vault_without_a_generation_opens_and_gains_one_on_its_first_write() {
    let path = format!(
        "{}/tests/fixtures/vault-v14.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let case: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let (dir, _clock, core) = core();
    let dir_path = dir.path().to_string_lossy().to_string();
    seal_container_vault(&dir_path, PASSWORD, 14, &case["payload"].to_string()).unwrap();
    assert_eq!(generation(&dir), Value::Null);
    core.unlock(PASSWORD.into()).unwrap();
    core.add_regular_account(NetworkId::Sepolia).unwrap();
    assert_eq!(generation(&dir), 1);
}
