//! A multisig relay's typed-data round (`relay-invite.ts`, and `mergedMultisigStrk20Invite` in
//! `store-rows.ts`): what a co-owner needs to sign the paymaster's typed data, without the proof.
//! Co-owners sign only `messageHash`, which must be this typed data's hash for the multisig; a
//! label is not a signed fact. The invite is kept as the JSON it arrived in, key order included,
//! because the extension's merge compares its typed data as text.
//!
//! Invites live in their own file, never in the CallSet store: that store refuses unknown fields,
//! so a row it cannot read would make every CallSet round unreadable.

use std::path::Path;

use serde::{Deserialize, Serialize};
use wallet_core::accounts::multisig::{normalize, signer_guid, ArgentMultisigConfig};
use wallet_core::js::json::{self as js, JsValue};
use wallet_core::js::num::utf16_len;
use wallet_core::send::proof_relay::{relay_typed_hash, typed_window};
use wallet_core::{stark_signature_is_valid, Felt};

use super::{refused, CoreError, Record};
use crate::{felt, multisig_constants, public_store, vault_rules::is_account_id, NetworkId};

pub(crate) const FILE: &str = "strk20-relay-invites.v1.json";
/// Per multisig, as the extension's `MAX_MULTISIG_STRK20_PROOFS`.
const MAX_ROWS: usize = 8;
const KEYS: [&str; 9] = [
    "accountAddress",
    "accountId",
    "fragments",
    "id",
    "messageHash",
    "signerPublicKeys",
    "summary",
    "threshold",
    "typedData",
];

/// One signer's signature over `messageHash`.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Fragment {
    pub public_key: String,
    pub r: String,
    pub s: String,
}

impl Fragment {
    fn value(&self) -> JsValue {
        JsValue::Object(vec![
            ("publicKey".into(), JsValue::String(self.public_key.clone())),
            ("r".into(), JsValue::String(self.r.clone())),
            ("s".into(), JsValue::String(self.s.clone())),
        ])
    }

    fn verifies(&self, hash: &Felt) -> bool {
        let parts = (
            felt::parse(&self.public_key),
            felt::parse(&self.r),
            felt::parse(&self.s),
        );
        matches!(parts, (Some(key), Some(r), Some(s)) if stark_signature_is_valid(&key, hash, &r, &s))
    }
}

/// A checked invite (`isMultisigStrk20RelayInvite`).
#[derive(Clone)]
pub(crate) struct Invite {
    value: JsValue,
    pub account_address: String,
    pub account_id: String,
    pub id: String,
    pub message_hash: Felt,
    pub signer_public_keys: Vec<String>,
    pub threshold: u32,
    pub fragments: Vec<Fragment>,
}

/// `isFelt`: a felt in its canonical spelling.
fn canonical(value: Option<&JsValue>) -> Option<String> {
    let text = value?.as_str()?;
    felt::parse_canonical(text).map(|_| text.to_string())
}

fn fragment(value: &JsValue) -> Option<Fragment> {
    value.as_object()?;
    Some(Fragment {
        public_key: canonical(value.get("publicKey"))?,
        r: canonical(value.get("r"))?,
        s: canonical(value.get("s"))?,
    })
}

fn guid(public_key: &str) -> Option<Felt> {
    signer_guid(&felt::parse(public_key)?).ok()
}

impl Invite {
    /// Reads and checks an invite for `network` (the multisig's): only its nine keys, an account
    /// id, canonical felts, a 1–280 character summary, distinct signers and a threshold within
    /// them, the id `accountId:messageHash`, typed data that hashes to `messageHash` through
    /// `dapp::typed_data`, and fragments that verify over it in strictly increasing GUID order.
    pub(crate) fn read(value: &JsValue, network: NetworkId) -> Option<Self> {
        let entries = value.as_object()?;
        if !entries.iter().all(|(key, _)| KEYS.contains(&key.as_str())) {
            return None;
        }
        let account_id = value.get("accountId")?.as_str()?.to_string();
        let account_address = canonical(value.get("accountAddress"))?;
        let message_hash = canonical(value.get("messageHash"))?;
        let summary = value.get("summary")?.as_str()?;
        let keys = value.get("signerPublicKeys")?.as_array()?;
        let signer_public_keys = keys
            .iter()
            .map(|key| canonical(Some(key)))
            .collect::<Option<Vec<_>>>()?;
        let threshold = value.get("threshold")?.as_f64()?;
        let fragments = value
            .get("fragments")?
            .as_array()?
            .iter()
            .map(fragment)
            .collect::<Option<Vec<_>>>()?;
        let distinct = signer_public_keys
            .iter()
            .enumerate()
            .all(|(at, key)| !signer_public_keys[..at].contains(key));
        if !is_account_id(&account_id)
            || summary.is_empty()
            || utf16_len(summary) > 280
            || !distinct
            || threshold.fract() != 0.0
            || threshold < 1.0
            || threshold > signer_public_keys.len() as f64
            || value.get("id")?.as_str()? != format!("{account_id}:{message_hash}")
            || value.get("typedData")?.as_object().is_none()
        {
            return None;
        }
        let invite = Self {
            value: value.clone(),
            message_hash: felt::parse(&message_hash)?,
            id: format!("{account_id}:{message_hash}"),
            account_address,
            account_id,
            signer_public_keys,
            threshold: threshold as u32,
            fragments,
        };
        let account = felt::parse(&invite.account_address)?;
        let budget = &crate::dapp::DAPP_POLICY.typed_data;
        relay_typed_hash(
            invite.typed_data(),
            &account,
            network,
            &invite.message_hash,
            budget,
        )?;
        invite.fragments_fit().then_some(invite)
    }

    pub(crate) fn typed_data(&self) -> &JsValue {
        // `read` refused an invite without it.
        self.value.get("typedData").unwrap_or(&JsValue::Null)
    }

    pub(crate) fn json(&self) -> String {
        self.value.to_json()
    }

    /// `fragmentsFit`: at most the threshold, members only, strictly increasing GUIDs, each
    /// verifying over `messageHash`.
    fn fragments_fit(&self) -> bool {
        if self.fragments.len() > self.threshold as usize {
            return false;
        }
        let mut prior = Felt::ZERO;
        for part in &self.fragments {
            let Some(guid) = guid(&part.public_key) else {
                return false;
            };
            if !self.signer_public_keys.contains(&part.public_key)
                || guid <= prior
                || !part.verifies(&self.message_hash)
            {
                return false;
            }
            prior = guid;
        }
        true
    }

    /// `isBoundToMultisig`: this multisig's id and address, and the live signer set and
    /// threshold, in any order. The chain is the typed data's domain, checked by its review.
    pub(crate) fn is_bound(&self, record: &Record, authority: &(u32, Vec<Felt>)) -> bool {
        let config = ArgentMultisigConfig {
            threshold: self.threshold,
            signer_public_keys: self.signer_public_keys.clone(),
        };
        let Ok((config, mut guids)) =
            normalize(&config, multisig_constants::argent_multisig_class())
        else {
            return false;
        };
        let mut live = authority.1.clone();
        guids.sort();
        live.sort();
        self.account_id == record.id
            && felt::parse(&self.account_address) == felt::parse(&record.address)
            && config.threshold == authority.0
            && guids == live
    }

    /// `withMultisigStrk20RelayInviteFragment`: one more verified member fragment, in GUID
    /// order; `None` when the invite is full, the signer is present or no member, or it does
    /// not verify.
    pub(crate) fn with_fragment(&self, part: Fragment) -> Option<Self> {
        if self.fragments.len() >= self.threshold as usize
            || self
                .fragments
                .iter()
                .any(|old| old.public_key == part.public_key)
            || !self.signer_public_keys.contains(&part.public_key)
            || !part.verifies(&self.message_hash)
        {
            return None;
        }
        let mut next = self.clone();
        next.fragments.push(part);
        let mut keyed = next
            .fragments
            .iter()
            .map(|part| guid(&part.public_key).map(|guid| (guid, part.clone())))
            .collect::<Option<Vec<_>>>()?;
        keyed.sort_by_key(|(guid, _)| *guid);
        next.fragments = keyed.into_iter().map(|(_, part)| part).collect();
        let fragments = JsValue::Array(next.fragments.iter().map(Fragment::value).collect());
        if let JsValue::Object(entries) = &mut next.value {
            for (key, value) in entries.iter_mut() {
                if key == "fragments" {
                    *value = fragments.clone();
                }
            }
        }
        Some(next)
    }

    /// `mergedMultisigStrk20Invite`: the union of two copies of one round (same hash, the same
    /// typed data as text, the same signers), adding only distinct fragments that verify.
    pub(crate) fn merged(&self, other: &Self) -> Option<Self> {
        let mut ours = self.signer_public_keys.clone();
        let mut theirs = other.signer_public_keys.clone();
        ours.sort();
        theirs.sort();
        if self.message_hash != other.message_hash
            || self.typed_data().to_json() != other.typed_data().to_json()
            || self.threshold != other.threshold
            || ours != theirs
        {
            return None;
        }
        let mut next = self.clone();
        for part in &other.fragments {
            if next.fragments.len() >= next.threshold as usize {
                break;
            }
            if next
                .fragments
                .iter()
                .any(|old| old.public_key == part.public_key)
            {
                continue;
            }
            next = next.with_fragment(part.clone())?;
        }
        Some(next)
    }
}

/// The `kind: "relay"` package's invite, as the extension's `parsedPackage` takes it.
pub(crate) fn package_invite(content: &str) -> Option<JsValue> {
    if content.len() > 30_000 {
        return None;
    }
    let package = js::parse(content)?;
    let version = package.get("version")?.as_f64()?;
    let invite = package.get("invite")?;
    (version == 1.0 && package.get("kind")?.as_str()? == "relay" && invite.as_object().is_some())
        .then(|| invite.clone())
}

/// The package a co-owner unwraps: `{"invite":…,"kind":"relay","version":1}`.
pub(crate) fn package(invite: &Invite) -> String {
    format!(
        r#"{{"invite":{},"kind":"relay","version":1}}"#,
        invite.json()
    )
}

/// What an upsert decided (`upsertInvite`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Upsert {
    Stored,
    Conflict,
    Full,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Store {
    version: u8,
    /// Each invite as its JSON text.
    invites: Vec<String>,
}

// Callers hold the maturity file lock across load, validation and write.
impl Store {
    pub(crate) fn load(dir: &Path) -> Result<Self, CoreError> {
        let store: Self = public_store::read(dir, FILE)?.unwrap_or(Self {
            version: 1,
            invites: Vec::new(),
        });
        if store.version != 1 {
            return Err(crate::files::storage(
                "STRK20 relay invite store unreadable",
            ));
        }
        Ok(store)
    }

    /// The stored invites that still check for `network` (`getInvite` re-validates each read).
    pub(crate) fn invites(&self, network: NetworkId) -> Vec<Invite> {
        self.invites
            .iter()
            .filter_map(|text| Invite::read(&js::parse(text)?, network))
            .collect()
    }

    pub(crate) fn get(&self, id: &str, network: NetworkId) -> Result<Invite, CoreError> {
        self.invites(network)
            .into_iter()
            .find(|invite| invite.id == id)
            .ok_or_else(|| refused("STRK20 relay invite not found"))
    }

    fn id_of(text: &str) -> Option<String> {
        Some(js::parse(text)?.get("id")?.as_str()?.to_string())
    }

    fn account_of(text: &str) -> Option<String> {
        Some(js::parse(text)?.get("accountId")?.as_str()?.to_string())
    }

    /// `upsertInvite`: merged into a stored copy, else placed; a full multisig makes room from
    /// an invite that no longer checks, already holds its threshold or whose window has closed
    /// at `now` (Unix seconds). The extension never evicts an expired invite (`store.ts`), so
    /// eight lapsed rounds would hold its store for good; this departure is deliberate.
    pub(crate) fn upsert(
        &mut self,
        dir: &Path,
        invite: &Invite,
        network: NetworkId,
        now: u64,
    ) -> Result<Upsert, CoreError> {
        let at = self
            .invites
            .iter()
            .position(|text| Self::id_of(text).as_deref() == Some(&invite.id));
        let current = at.and_then(|at| Invite::read(&js::parse(&self.invites[at])?, network));
        let merged = match &current {
            Some(current) => match current.merged(invite) {
                Some(merged) => merged,
                None => return Ok(Upsert::Conflict),
            },
            None => invite.clone(),
        };
        let mut next = self.invites.clone();
        if let Some(at) = at {
            next[at] = merged.json();
        } else {
            let own: Vec<usize> = (0..next.len())
                .filter(|at| Self::account_of(&next[*at]).as_deref() == Some(&invite.account_id))
                .collect();
            if own.len() >= MAX_ROWS {
                let evictable = own.into_iter().find(|at| {
                    js::parse(&next[*at])
                        .and_then(|value| Invite::read(&value, network))
                        .is_none_or(|old| {
                            old.fragments.len() >= old.threshold as usize
                                || typed_window(old.typed_data())
                                    .is_none_or(|window| window.execute_before <= now)
                        })
                });
                let Some(victim) = evictable else {
                    return Ok(Upsert::Full);
                };
                next.remove(victim);
            }
            next.push(merged.json());
        }
        let next = Self {
            version: 1,
            invites: next,
        };
        // Never write what `load` would refuse to read back.
        let bytes = serde_json::to_vec(&next).map_or(u64::MAX, |bytes| bytes.len() as u64);
        if bytes > public_store::MAX_FILE_BYTES {
            return Ok(Upsert::Full);
        }
        public_store::write(dir, FILE, &next)?;
        *self = next;
        Ok(Upsert::Stored)
    }

    fn remove_account(&mut self, dir: &Path, id: &str) -> Result<(), CoreError> {
        let before = self.invites.len();
        self.invites
            .retain(|text| Self::account_of(text).as_deref() != Some(id));
        if self.invites.len() != before {
            public_store::write(dir, FILE, self)?;
        }
        Ok(())
    }
}

/// Drops `id`'s invites. A store that does not read back is removed whole: it holds no secret,
/// and removing a multisig (or a wallet) must not wait on it.
pub(crate) fn remove_account(dir: &Path, id: &str) -> Result<(), CoreError> {
    match Store::load(dir) {
        Ok(mut store) => store.remove_account(dir, id),
        Err(_) => public_store::remove(dir, FILE),
    }
}
