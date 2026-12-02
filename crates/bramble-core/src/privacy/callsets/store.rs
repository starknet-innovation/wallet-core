//! The authorization and its optional local continuation share one durable write.

use std::path::Path;

use serde::{Deserialize, Serialize};

use super::{refused, Authorization, CoreError, State};
use crate::public_store;

pub(crate) const FILE: &str = "strk20-callsets.v1.json";
/// Per multisig, as the extension's `MAX_MULTISIG_STRK20_AUTHORIZATIONS`.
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
        if store.version != 1 {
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

    /// `dropHeld`: a stale request is forgotten so the round can be prepared again. The
    /// authorization stays; a proved continuation is a proof, not a hold, and stays too.
    pub(super) fn drop_held(&mut self, dir: &Path, id: &str) -> Result<(), CoreError> {
        let row = self.rows.iter_mut().find(|row| row.authorization.id == id);
        if let Some(row) = row.filter(|row| row.held.as_ref().is_some_and(|held| !held.proved)) {
            row.held = None;
            public_store::write(dir, FILE, self)?;
        }
        Ok(())
    }

    pub(super) fn upsert(
        &mut self,
        dir: &Path,
        auth: Authorization,
        held: Option<Continuation>,
    ) -> Result<bool, CoreError> {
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
            // `placeMultisigStrk20Row`: one multisig never evicts another's rows, and a full one
            // makes room only from its oldest ready round.
            let own = |row: &Row| row.authorization.account_id == auth.account_id;
            if self.rows.iter().filter(|row| own(row)).count() >= MAX_ROWS {
                let victim = self
                    .rows
                    .iter()
                    .position(|row| own(row) && row.authorization.state == State::Ready)
                    .ok_or_else(|| refused("STRK20 CallSet store is full"))?;
                self.rows.remove(victim);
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

#[cfg(test)]
mod tests {
    use super::super::wire::{Request, Strk20CallSetKind};
    use super::*;

    fn auth(account: &str, n: usize) -> Authorization {
        Authorization {
            account_address: "0x1".into(),
            account_id: account.into(),
            calls: Vec::new(),
            chain_id: "0x1".into(),
            fragments: Vec::new(),
            hash: format!("0x{n:x}"),
            id: format!("{account}:0x{n:x}"),
            request: Request {
                kind: Strk20CallSetKind::Register,
                token: None,
                recipient: None,
                amount: None,
            },
            signer_public_keys: Vec::new(),
            state: State::Collecting,
            summary: "Register this multisig's private balance".into(),
            threshold: 1,
        }
    }

    #[test]
    fn a_full_multisig_evicts_only_its_own_ready_rounds() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::load(dir.path()).unwrap();
        for n in 0..MAX_ROWS {
            assert!(store.upsert(dir.path(), auth("a", n), None).unwrap());
        }
        assert!(store.upsert(dir.path(), auth("a", 99), None).is_err());
        // Another multisig's rows have room of their own.
        assert!(store.upsert(dir.path(), auth("b", 0), None).unwrap());

        store.rows[3].authorization.state = State::Ready;
        assert!(store.upsert(dir.path(), auth("a", 99), None).unwrap());
        let stored = Store::load(dir.path()).unwrap();
        assert_eq!(stored.rows.len(), MAX_ROWS + 1);
        assert!(stored.get("a:0x3").is_err());
        assert!(stored.get("a:0x63").is_ok());
    }
}
