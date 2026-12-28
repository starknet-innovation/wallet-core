//! The shared-account registry (`multisigs.json`). `records` hold the extension's exact
//! `ArgentMultisigRecord` shape (`packages/features/multisig/src/repository-schema.ts`) and are
//! validated the way `isArgentMultisigRecord` validates them, so a later export maps them one to
//! one. `observed` is mobile-only: the signer GUIDs and threshold of a joined account whose GUIDs
//! did not all resolve to Stark keys. It never feeds `currentConfig`, and an export drops it.

use std::path::Path;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use wallet_core::accounts::multisig_records;

use crate::networks::NetworkId;
use crate::wallet::guard;
use crate::{multisig_constants, public_store, CoreError};

pub use wallet_core::accounts::multisig_records::{
    stored_config, Authority, Deployment, PublicConfig, Record,
};

/// Mobile-only chain authority for a record without `currentConfig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Observed {
    pub id: String,
    pub signer_guids: Vec<String>,
    pub threshold: u32,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    version: u32,
    pub records: Vec<Record>,
    pub observed: Vec<Observed>,
}

fn unreadable() -> CoreError {
    CoreError::Storage {
        reason: format!("{} unreadable", public_store::MULTISIGS),
    }
}

/// `isArgentMultisigRecord` on the pinned class and name limit.
///
/// Checking a deployment derives its address, and with a multisig presented every request a site
/// makes reads the registry, so the records that last passed are remembered. Only an equal record
/// is taken as checked: the verdict depends on nothing else, and a record is public data.
pub fn is_record(record: &Record) -> bool {
    static PASSED: Mutex<Vec<Record>> = Mutex::new(Vec::new());
    if guard(&PASSED).contains(record) {
        return true;
    }
    let limits = &multisig_constants::get().limits;
    let class = multisig_constants::argent_multisig_class();
    let ok = multisig_records::is_record(record, class, limits.name_length);
    if ok {
        let mut passed = guard(&PASSED);
        if passed.len() >= limits.multisigs {
            passed.remove(0);
        }
        passed.push(record.clone());
    }
    ok
}

/// `isMultisigName` on Bramble's name limit.
pub fn is_name(name: &str) -> bool {
    multisig_records::is_name(name, multisig_constants::get().limits.name_length)
}

/// Ascending, canonical, unique, non-zero GUIDs with a threshold in `1..=n`.
pub fn is_authority(signer_guids: &[String], threshold: u32) -> bool {
    multisig_records::is_authority(
        signer_guids,
        threshold,
        multisig_constants::argent_multisig_class(),
    )
}

/// Reads and validates the registry; a missing file is empty, an invalid one fails closed.
pub fn load(dir: &Path) -> Result<File, CoreError> {
    let Some(file) = public_store::read::<File>(dir, public_store::MULTISIGS)? else {
        return Ok(File {
            version: 1,
            ..File::default()
        });
    };
    let records = &file.records;
    let unique = records
        .iter()
        .enumerate()
        .all(|(index, record)| records[..index].iter().all(|other| other.id != record.id));
    let observed_ok = file.observed.iter().enumerate().all(|(index, observed)| {
        records
            .iter()
            .any(|record| record.id == observed.id && record.current_config.is_none())
            && file.observed[..index]
                .iter()
                .all(|other| other.id != observed.id)
            && is_authority(&observed.signer_guids, observed.threshold)
    });
    if file.version != 1
        || records.len() > multisig_constants::get().limits.multisigs
        || !unique
        || !records.iter().all(is_record)
        || !observed_ok
    {
        return Err(unreadable());
    }
    Ok(file)
}

/// Writes the registry after re-validating it.
pub fn store(dir: &Path, file: &File) -> Result<(), CoreError> {
    if !file.records.iter().all(is_record) {
        return Err(unreadable());
    }
    public_store::write(dir, public_store::MULTISIGS, file)
}

/// The authority a record commits to: `currentConfig`, else `deployment`, else `observed`. A
/// record whose stored keys do not normalise has none; `observed` is consulted only for a record
/// with neither `currentConfig` nor `deployment`.
pub fn authority(file: &File, record: &Record) -> Option<Authority> {
    if record.current_config.is_some() || record.deployment.is_some() {
        return multisig_records::authority(record, multisig_constants::argent_multisig_class());
    }
    file.observed
        .iter()
        .find(|observed| observed.id == record.id)
        .map(|observed| Authority {
            threshold: observed.threshold,
            signer_guids: observed.signer_guids.clone(),
        })
}

/// Builds a record's id and checks the address is canonical and non-zero.
pub fn record_id(network: NetworkId, address: &str) -> Result<String, CoreError> {
    Ok(multisig_records::record_id(network, address)?)
}

fn full() -> CoreError {
    CoreError::InvalidInput {
        reason: "shared account registry is full".into(),
    }
}

/// Stores a joined record. An existing record keeps its name and deployment; a fresh resolved
/// `currentConfig` replaces the stored one, as the extension's `addRecord` does through
/// `updateCurrentConfig`, so a signer rotation or threshold change reaches the trust judge.
pub fn upsert_joined(
    dir: &Path,
    record: Record,
    observed: Option<Observed>,
) -> Result<Record, CoreError> {
    let mut file = load(dir)?;
    let count = file.records.len();
    let stored = match file
        .records
        .iter_mut()
        .find(|stored| stored.id == record.id)
    {
        Some(existing) => {
            // The extension's `addRecord`: a fresh, fully resolved authority replaces the stored
            // one (a rotation or threshold change); an unresolved read keeps what is stored.
            if record.current_config.is_some() {
                existing.current_config = record.current_config.clone();
            }
            existing.clone()
        }
        None if count >= multisig_constants::get().limits.multisigs => return Err(full()),
        None => {
            file.records.push(record.clone());
            record
        }
    };
    file.observed.retain(|entry| entry.id != stored.id);
    if stored.current_config.is_none() {
        if let Some(observed) = observed {
            file.observed.push(observed);
        }
    }
    store(dir, &file)?;
    Ok(stored)
}

/// Stores a created setup. An existing record keeps its name when none is given and its
/// `currentConfig`; the deployment commitment is replaced (the same address implies the same one).
pub fn upsert_setup(dir: &Path, record: Record) -> Result<Record, CoreError> {
    let mut file = load(dir)?;
    let count = file.records.len();
    let stored = match file
        .records
        .iter_mut()
        .find(|stored| stored.id == record.id)
    {
        Some(existing) => {
            existing.deployment = record.deployment.clone();
            if record.name.is_some() {
                existing.name = record.name.clone();
            }
            existing.clone()
        }
        None if count >= multisig_constants::get().limits.multisigs => return Err(full()),
        None => {
            file.records.push(record.clone());
            record
        }
    };
    store(dir, &file)?;
    Ok(stored)
}

/// The extension's `updateCurrentConfig`: stores `next` as record `id`'s `currentConfig` only
/// while its stored configuration is still `expected`. `false` on a conflict or a missing record.
pub fn advance_config(
    dir: &Path,
    id: &str,
    expected: &PublicConfig,
    next: PublicConfig,
) -> Result<bool, CoreError> {
    let mut file = load(dir)?;
    let Some(record) = file.records.iter_mut().find(|record| record.id == id) else {
        return Ok(false);
    };
    if stored_config(record).as_ref() != Some(expected) {
        return Ok(false);
    }
    record.current_config = Some(next);
    // `observed` backs only a record without `currentConfig`.
    file.observed.retain(|observed| observed.id != id);
    store(dir, &file)?;
    Ok(true)
}

/// Sets or clears a record's name and changes nothing else (`renameMultisigIn`). False when no
/// record has `id`; the caller checks the name first.
pub fn rename(dir: &Path, id: &str, name: Option<String>) -> Result<bool, CoreError> {
    let mut file = load(dir)?;
    let Some(record) = file.records.iter_mut().find(|record| record.id == id) else {
        return Ok(false);
    };
    record.name = name;
    store(dir, &file).map(|()| true)
}

/// Removes a record and its observed authority.
pub fn remove(dir: &Path, id: &str) -> Result<(), CoreError> {
    let mut file = load(dir)?;
    file.records.retain(|record| record.id != id);
    file.observed.retain(|observed| observed.id != id);
    store(dir, &file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(current_config: Option<PublicConfig>, deployment: Option<Deployment>) -> Record {
        Record {
            account_contract_type: "argent-multisig".into(),
            address: "0x123".into(),
            class_hash: crate::argent_multisig::class_hash().into(),
            current_config,
            deployment,
            id: "SN_SEPOLIA:0x123".into(),
            name: None,
            network_id: "SN_SEPOLIA".into(),
        }
    }

    #[test]
    fn observed_backs_only_a_record_without_keys() {
        let observed = Observed {
            id: "SN_SEPOLIA:0x123".into(),
            signer_guids: vec!["0x1".into()],
            threshold: 1,
        };
        let file = File {
            version: 1,
            records: Vec::new(),
            observed: vec![observed.clone()],
        };
        assert_eq!(
            authority(&file, &record(None, None)),
            Some(Authority {
                threshold: 1,
                signer_guids: observed.signer_guids,
            })
        );
        let bad_keys = vec!["0xABC".to_string()];
        let broken_deployment = Deployment {
            salt: "0x0".into(),
            signer_public_keys: bad_keys.clone(),
            threshold: 1,
        };
        assert_eq!(
            authority(&file, &record(None, Some(broken_deployment))),
            None
        );
        let broken_config = PublicConfig {
            signer_public_keys: bad_keys,
            threshold: 1,
        };
        assert_eq!(authority(&file, &record(Some(broken_config), None)), None);
    }

    /// `updateCurrentConfig`: a compare-and-set on the stored (else deployed) configuration.
    #[test]
    fn a_config_advances_only_from_the_expected_one() {
        let dir = tempfile::tempdir().unwrap();
        let config = |threshold| {
            let (normalized, _) =
                crate::argent_multisig::normalize(&crate::argent_multisig::ArgentMultisigConfig {
                    threshold,
                    signer_public_keys: vec!["0x111".into(), "0x222".into()],
                })
                .unwrap();
            PublicConfig {
                signer_public_keys: normalized.signer_public_keys,
                threshold,
            }
        };
        let (two, one) = (config(2), config(1));
        upsert_joined(dir.path(), record(Some(two.clone()), None), None).unwrap();
        let id = "SN_SEPOLIA:0x123";
        assert!(!advance_config(dir.path(), id, &one, two.clone()).unwrap());
        assert!(!advance_config(dir.path(), "SN_SEPOLIA:0x124", &two, one.clone()).unwrap());
        assert!(advance_config(dir.path(), id, &two, one.clone()).unwrap());
        assert_eq!(
            load(dir.path()).unwrap().records[0].current_config,
            Some(one)
        );
    }

    /// A record that passed is remembered; one that differs from it anywhere is checked afresh.
    #[test]
    fn a_remembered_record_admits_only_its_equal() {
        let predicted = crate::argent_multisig::predict(
            &crate::argent_multisig::ArgentMultisigConfig {
                threshold: 1,
                signer_public_keys: vec!["0x111".into(), "0x222".into()],
            },
            "0x7",
        )
        .unwrap();
        let good = Record {
            address: predicted.address.clone(),
            id: format!("SN_SEPOLIA:{}", predicted.address),
            deployment: Some(Deployment {
                salt: predicted.salt,
                signer_public_keys: predicted.config.signer_public_keys,
                threshold: 1,
            }),
            ..record(None, None)
        };
        let edited = |edit: fn(&mut Record)| {
            let mut other = good.clone();
            edit(&mut other);
            other
        };
        let bad = [
            edited(|r| r.deployment.as_mut().unwrap().salt = "0x8".into()),
            edited(|r| r.deployment.as_mut().unwrap().threshold = 2),
            edited(|r| r.address = "0x123".into()),
            edited(|r| r.class_hash = "0x1".into()),
            edited(|r| r.name = Some(String::new())),
        ];
        for _ in 0..2 {
            assert!(is_record(&good));
            assert!(!bad.iter().any(is_record));
        }
        // Edited on disk after it loaded, the registry is judged again and refused.
        let dir = tempfile::tempdir().unwrap();
        upsert_setup(dir.path(), good.clone()).unwrap();
        assert!(load(dir.path()).is_ok());
        let path = dir.path().join(public_store::MULTISIGS);
        let text = std::fs::read_to_string(&path).unwrap();
        let salt = r#""salt":"0x7""#;
        assert!(text.contains(salt));
        std::fs::write(&path, text.replace(salt, r#""salt":"0x8""#)).unwrap();
        assert!(load(dir.path()).is_err());
        std::fs::write(&path, text).unwrap();
        assert!(load(dir.path()).is_ok());
    }
}
