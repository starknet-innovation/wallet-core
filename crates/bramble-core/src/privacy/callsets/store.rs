//! The authorization and its optional local continuation share one durable write.

use std::path::Path;

use serde::{Deserialize, Serialize};
use wallet_core::send::proof_relay::FeeWithdrawal;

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
    /// The relay fee a send or unshield was compiled with (the extension's held `plan`). Resume
    /// proves with exactly this fee, never a new quote, since the signed calldata names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) plan: Option<HeldFee>,
    /// A relayed proof the relay accepted (the extension's relay `submitted`). The maturity
    /// journal, not this flag, is what stops a second write.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) submitted: bool,
    /// The account intent this proof was frozen into (the extension's proof record `intentId`).
    /// Kept with the proof, and forgotten with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) intent: Option<String>,
}

/// A frozen relay fee withdrawal: canonical felts and a decimal amount.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HeldFee {
    pub(super) token: String,
    pub(super) recipient: String,
    pub(super) amount: String,
}

impl HeldFee {
    pub(super) fn of(fee: &FeeWithdrawal) -> Self {
        Self {
            token: crate::felt::canonical(&fee.token),
            recipient: crate::felt::canonical(&fee.recipient),
            amount: fee.amount.to_string(),
        }
    }

    pub(super) fn fee(&self) -> Option<FeeWithdrawal> {
        let fee = FeeWithdrawal {
            token: crate::felt::parse_canonical_non_zero(&self.token)?,
            recipient: crate::felt::parse_canonical_non_zero(&self.recipient)?,
            amount: self.amount.parse().ok()?,
        };
        (Self::of(&fee) == *self).then_some(fee)
    }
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
    /// Multisig ids whose viewing key a co-owner is known to hold (the extension's `sharedKeys`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    shared_keys: Vec<String>,
}

/// The extension's `hasLiveRelay`: this wallet holds a proved send or unshield of multisig `id`
/// the relay has not accepted, the only copy of its proof. The caller holds the maturity lock.
pub(crate) fn has_live_relay(dir: &Path, id: &str) -> Result<bool, CoreError> {
    Ok(Store::load(dir)?.rows.iter().any(|row| {
        row.authorization.account_id == id
            && row.authorization.request.is_relayed()
            && row
                .held
                .as_ref()
                .is_some_and(|held| held.proved && !held.submitted)
    }))
}

// Callers hold the maturity file lock across load, validation and write.
impl Store {
    pub(super) fn load(dir: &Path) -> Result<Self, CoreError> {
        let store: Self = public_store::read(dir, FILE)?.unwrap_or(Self {
            version: 1,
            rows: Vec::new(),
            shared_keys: Vec::new(),
        });
        if store.version != 1 {
            return Err(crate::files::storage("STRK20 CallSet store unreadable"));
        }
        Ok(store)
    }

    pub(super) fn remove_account(&mut self, dir: &Path, id: &str) -> Result<(), CoreError> {
        let before = (self.rows.len(), self.shared_keys.len());
        // Validate every filename before committing. As in discard, the durable index must
        // stop referencing the proofs before the first one can be deleted.
        let proofs = self
            .rows
            .iter()
            .filter(|row| row.authorization.account_id == id && row.held.is_some())
            .map(|row| super::proof_record::proof_file(&row.authorization))
            .collect::<Result<Vec<_>, _>>()?;
        self.rows.retain(|row| row.authorization.account_id != id);
        self.shared_keys.retain(|shared| shared != id);
        if (self.rows.len(), self.shared_keys.len()) != before {
            public_store::write(dir, FILE, self)?;
            for file in proofs {
                public_store::remove(dir, &file)?;
            }
        }
        Ok(())
    }

    pub(super) fn is_key_shared(&self, id: &str) -> bool {
        self.shared_keys.iter().any(|shared| shared == id)
    }

    pub(super) fn mark_key_shared(
        &mut self,
        dir: &Path,
        id: &str,
        shared: bool,
    ) -> Result<(), CoreError> {
        if self.is_key_shared(id) == shared {
            return Ok(());
        }
        self.shared_keys.retain(|other| other != id);
        if shared {
            self.shared_keys.push(id.into());
        }
        public_store::write(dir, FILE, self)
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

    /// A relayed proof the relay accepted.
    pub(super) fn mark_submitted(&mut self, dir: &Path, id: &str) -> Result<(), CoreError> {
        let held = self
            .rows
            .iter_mut()
            .find(|row| row.authorization.id == id)
            .and_then(|row| row.held.as_mut())
            .filter(|held| held.proved)
            .ok_or_else(|| refused("STRK20 CallSet proof not found"))?;
        if !held.submitted {
            held.submitted = true;
            public_store::write(dir, FILE, self)?;
        }
        Ok(())
    }

    /// Links a proved account action to the intent it was proposed as.
    pub(super) fn mark_proposed(
        &mut self,
        dir: &Path,
        id: &str,
        intent: &str,
    ) -> Result<(), CoreError> {
        let held = self
            .rows
            .iter_mut()
            .find(|row| row.authorization.id == id)
            .and_then(|row| row.held.as_mut())
            .filter(|held| held.proved)
            .ok_or_else(|| refused("STRK20 CallSet proof not found"))?;
        if held.intent.as_deref() != Some(intent) {
            held.intent = Some(intent.into());
            public_store::write(dir, FILE, self)?;
        }
        Ok(())
    }

    /// Removes the row `id` and its proof file, if it has one.
    pub(super) fn discard(&mut self, dir: &Path, id: &str) -> Result<(), CoreError> {
        let index = self
            .rows
            .iter()
            .position(|row| row.authorization.id == id)
            .ok_or_else(|| refused("STRK20 CallSet authorization not found"))?;
        let row = self.rows.remove(index);
        public_store::write(dir, FILE, self)?;
        if row.held.is_some() {
            public_store::remove(dir, &super::proof_record::proof_file(&row.authorization)?)?;
        }
        Ok(())
    }

    /// A proved request that can never be sent (its proof window closed before any write was
    /// journaled) is forgotten with its proof, so the action is reviewed and prepared again.
    pub(super) fn forget_proved(&mut self, dir: &Path, id: &str) -> Result<(), CoreError> {
        let Some(row) = self.rows.iter_mut().find(|row| row.authorization.id == id) else {
            return Ok(());
        };
        if row
            .held
            .as_ref()
            .is_some_and(|held| held.proved && !held.submitted)
        {
            let file = super::proof_record::proof_file(&row.authorization)?;
            row.held = None;
            public_store::write(dir, FILE, self)?;
            public_store::remove(dir, &file)?;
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
        is_sound: impl Fn(&Authorization) -> bool,
    ) -> Result<bool, CoreError> {
        if let Some(row) = self
            .rows
            .iter_mut()
            .find(|row| row.authorization.id == auth.id)
        {
            // `upsertAuthorization`: a stored round that no longer validates gives way to the
            // checked one; its continuation stays, as the extension's held row keyed by id does.
            if !is_sound(&row.authorization) {
                row.authorization = auth;
                if held.is_some() {
                    row.held = held;
                }
                public_store::write(dir, FILE, self)?;
                return Ok(true);
            }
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

    fn proved(dir: &Path, account: &str, n: usize) -> std::path::PathBuf {
        let authorization = auth(account, n);
        let file = dir.join(super::super::proof_record::proof_file(&authorization).unwrap());
        std::fs::write(&file, b"proof").unwrap();
        let held = Continuation {
            proving_block: 7,
            pool_nonce: "0x2a".into(),
            proved: true,
            plan: None,
            submitted: false,
            intent: None,
        };
        assert!(Store::load(dir)
            .unwrap()
            .upsert(dir, authorization, Some(held), |_| true)
            .unwrap());
        file
    }

    #[test]
    fn failed_account_index_write_keeps_every_proof_for_retry() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let first = proved(dir, "a", 1);
        let second = proved(dir, "a", 2);
        let other = proved(dir, "b", 3);
        let before = std::fs::read(dir.join(FILE)).unwrap();
        let blocker = dir.join(format!("{FILE}.tmp"));
        std::fs::create_dir(&blocker).unwrap();
        assert!(Store::load(dir).unwrap().remove_account(dir, "a").is_err());
        assert_eq!(std::fs::read(dir.join(FILE)).unwrap(), before);
        for file in [&first, &second, &other] {
            assert_eq!(std::fs::read(file).unwrap(), b"proof");
        }

        std::fs::remove_dir(blocker).unwrap();
        Store::load(dir).unwrap().remove_account(dir, "a").unwrap();
        let stored = Store::load(dir).unwrap();
        assert_eq!(stored.rows.len(), 1);
        assert!(stored.get("b:0x3").is_ok());
        assert!(!first.exists() && !second.exists());
        assert_eq!(std::fs::read(other).unwrap(), b"proof");
    }

    #[test]
    fn failed_proof_cleanup_cannot_leave_a_proved_row() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let proof = proved(dir, "a", 1);
        // The proof is removed, then cleanup of its temporary file fails.
        std::fs::create_dir(proof.with_extension("json.tmp")).unwrap();
        assert!(Store::load(dir).unwrap().remove_account(dir, "a").is_err());
        assert!(!proof.exists());
        assert!(Store::load(dir).unwrap().rows.is_empty());
    }

    #[test]
    fn a_full_multisig_evicts_only_its_own_ready_rounds() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::load(dir.path()).unwrap();
        for n in 0..MAX_ROWS {
            assert!(store
                .upsert(dir.path(), auth("a", n), None, |_| true)
                .unwrap());
        }
        assert!(store
            .upsert(dir.path(), auth("a", 99), None, |_| true)
            .is_err());
        // Another multisig's rows have room of their own.
        assert!(store
            .upsert(dir.path(), auth("b", 0), None, |_| true)
            .unwrap());

        store.rows[3].authorization.state = State::Ready;
        assert!(store
            .upsert(dir.path(), auth("a", 99), None, |_| true)
            .unwrap());
        let stored = Store::load(dir.path()).unwrap();
        assert_eq!(stored.rows.len(), MAX_ROWS + 1);
        assert!(stored.get("a:0x3").is_err());
        assert!(stored.get("a:0x63").is_ok());
    }

    #[test]
    fn an_unsound_stored_round_is_replaced_and_a_sound_one_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::load(dir.path()).unwrap();
        let held = Continuation {
            proving_block: 7,
            pool_nonce: "0x2a".into(),
            proved: false,
            plan: None,
            submitted: false,
            intent: None,
        };
        assert!(store
            .upsert(dir.path(), auth("a", 1), Some(held.clone()), |_| true)
            .unwrap());
        let mut moved = auth("a", 1);
        moved.signer_public_keys = vec!["0x5".into()];
        // A sound round signed for another signer set is the extension's `conflict`.
        assert!(!store
            .upsert(dir.path(), moved.clone(), None, |_| true)
            .unwrap());
        assert!(store
            .get("a:0x1")
            .unwrap()
            .authorization
            .signer_public_keys
            .is_empty());
        // One that no longer validates is replaced, and keeps its continuation.
        assert!(store
            .upsert(dir.path(), moved.clone(), None, |_| false)
            .unwrap());
        let stored = Store::load(dir.path()).unwrap();
        let row = stored.get("a:0x1").unwrap();
        assert!(row.authorization == moved && row.held == Some(held));
    }
}
