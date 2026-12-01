//! The authorization and its optional local continuation share one durable write.

use std::path::Path;

use serde::{Deserialize, Serialize};

use super::{refused, Authorization, CoreError};
use crate::public_store;

pub(crate) const FILE: &str = "strk20-callsets.v1.json";
const MAX_ROWS: usize = 25;

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Continuation {
    pub(super) proving_block: u64,
    pub(super) pool_nonce: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) proved: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Row {
    pub(super) authorization: Authorization,
    pub(super) held: Option<Continuation>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Store {
    version: u8,
    pub(super) rows: Vec<Row>,
}

// Callers hold the maturity file lock across load, validation and write.
impl Store {
    pub(super) fn load(dir: &Path) -> Result<Self, CoreError> {
        let store: Self = public_store::read(dir, FILE)?.unwrap_or(Self {
            version: 1,
            rows: Vec::new(),
        });
        if store.version != 1 || store.rows.len() > MAX_ROWS {
            return Err(crate::files::storage("STRK20 CallSet store unreadable"));
        }
        Ok(store)
    }

    pub(super) fn remove_account(&mut self, dir: &Path, id: &str) -> Result<(), CoreError> {
        let before = self.rows.len();
        for row in self
            .rows
            .iter()
            .filter(|row| row.authorization.account_id == id && row.held.is_some())
        {
            let file = super::proof_record::proof_file(&row.authorization)?;
            public_store::remove(dir, &file)?;
        }
        self.rows.retain(|row| row.authorization.account_id != id);
        if self.rows.len() != before {
            public_store::write(dir, FILE, self)?;
        }
        Ok(())
    }

    pub(super) fn get(&self, id: &str) -> Result<&Row, CoreError> {
        self.rows
            .iter()
            .find(|row| row.authorization.id == id)
            .ok_or_else(|| refused("STRK20 CallSet authorization not found"))
    }

    pub(super) fn mark_proved(&mut self, dir: &Path, id: &str) -> Result<(), CoreError> {
        let held = self
            .rows
            .iter_mut()
            .find(|row| row.authorization.id == id)
            .and_then(|row| row.held.as_mut())
            .ok_or_else(|| refused("STRK20 CallSet request not found"))?;
        if !held.proved {
            held.proved = true;
            public_store::write(dir, FILE, self)?;
        }
        Ok(())
    }

    pub(super) fn upsert(
        &mut self,
        dir: &Path,
        mut auth: Authorization,
        held: Option<Continuation>,
    ) -> Result<bool, CoreError> {
        auth.summary = auth.request.summary();
        if let Some(row) = self
            .rows
            .iter_mut()
            .find(|row| row.authorization.id == auth.id)
        {
            let mut merged = row.authorization.clone();
            merged.fragments.clone_from(&auth.fragments);
            merged.state = auth.state;
            if merged != auth || (row.held.is_some() && held.is_some() && row.held != held) {
                return Ok(false);
            }
            merged = row.authorization.clone();
            for fragment in auth.fragments {
                merged.insert(fragment);
            }
            if merged == row.authorization && (held.is_none() || held == row.held) {
                return Ok(true);
            }
            row.authorization = merged;
            if held.is_some() {
                row.held = held;
            }
        } else {
            if self.rows.len() >= MAX_ROWS {
                return Err(refused("STRK20 CallSet store is full"));
            }
            self.rows.push(Row {
                authorization: auth,
                held,
            });
        }
        public_store::write(dir, FILE, self)?;
        Ok(true)
    }
}
