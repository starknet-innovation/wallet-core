//! The activity log's bytes: `{version: 1, scopes, sync}` in and out of `Log`.
//!
//! A log this wallet wrote parses straight into its rows. Anything else (a row of another shape,
//! an unknown or a repeated key) makes that parse fail as a whole, so the file is then read
//! value by value, where one bad row is dropped and the rest survive. Both give the same log.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::store::{scope_network, valid_row, Entry, Log, SyncRecord};
use crate::history::activity::ENTRY_KEYS;

type Scopes<T> = BTreeMap<String, Vec<T>>;

#[derive(Deserialize)]
struct File<Scopes, Sync> {
    version: u32,
    scopes: Scopes,
    /// History-read bookkeeping per scope (`markHistorySynced`); absent in older files.
    #[serde(default)]
    sync: Sync,
}

#[derive(Serialize)]
struct FileRef<'a> {
    version: u32,
    scopes: &'a Scopes<Entry>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    sync: &'a [SyncRecord],
}

/// The log in `bytes`, its invalid rows and sync records dropped; `None` when it is not a
/// version 1 file. With `only`, no other scope is judged or returned: for a read, never a save.
pub(super) fn decode(bytes: &[u8], only: Option<&str>) -> Option<Log> {
    let file = serde_json::from_slice::<File<Scopes<Entry>, Vec<SyncRecord>>>(bytes)
        .ok()
        .or_else(|| by_value(bytes))
        .filter(|file| file.version == 1)?;
    let (mut scopes, mut sync) = (file.scopes, file.sync);
    sync.retain(|record| record.synced_at < (1u64 << 53));
    if let Some(only) = only {
        scopes.retain(|scope, _| scope == only);
    }
    for (scope, rows) in &mut scopes {
        match scope_network(scope) {
            Some(network) => rows.retain(|row| valid_row(row, scope, network)),
            None => rows.clear(),
        }
    }
    Some(Log { scopes, sync })
}

/// The file with every row and record read on its own, those of another shape dropped.
fn by_value(bytes: &[u8]) -> Option<File<Scopes<Entry>, Vec<SyncRecord>>> {
    let file: File<Scopes<Value>, Vec<Value>> = serde_json::from_slice(bytes).ok()?;
    let row = |mut value: Value| {
        // `Entry` refuses a key it does not know; a stored row only loses it.
        if let Value::Object(map) = &mut value {
            map.retain(|key, _| ENTRY_KEYS.contains(&key.as_str()));
        }
        serde_json::from_value(value).ok()
    };
    Some(File {
        version: file.version,
        scopes: file
            .scopes
            .into_iter()
            .map(|(scope, rows)| (scope, rows.into_iter().filter_map(row).collect()))
            .collect(),
        sync: file
            .sync
            .into_iter()
            .filter_map(|value| serde_json::from_value(value).ok())
            .collect(),
    })
}

/// The file's bytes. Every struct declares its keys in alphabetical order, the stored order.
pub(super) fn encode(scopes: &Scopes<Entry>, sync: &[SyncRecord]) -> Option<Vec<u8>> {
    serde_json::to_vec(&FileRef {
        version: 1,
        scopes,
        sync,
    })
    .ok()
}

#[cfg(test)]
#[path = "log_file_tests.rs"]
mod tests;
