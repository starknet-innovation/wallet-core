//! Schema 15's additions (`schema/schema-pq.ts` and `wallet-model/src/accounts/post-quantum.ts`
//! on Bramble `main`, issue 1140): `pqSigners`, the post-quantum signer of each protected account,
//! and `pqPending`, a turn-on broadcast but not yet settled. Both are optional maps keyed by
//! account id, public data only, and may name only the vault's own OpenZeppelin accounts on its
//! own ladder (`starknet-bip44`, no `seedId`).
//!
//! Mobile does not sign for a protected account yet (PLAN.md, P18): an account either map names
//! signs nothing Stark-only on chain, so it is kept (`vault_wire::Kept`), listed as
//! `UnusableReason::QuantumProtected`, and both maps are written back as read.
//!
//! Like `accountProvenance`, `isVaultV15` sets both aside before the rest meets the JSON budget,
//! so their size is bounded here: at most `MAX_ARRAY_LENGTH` entries, and a public key no longer
//! than the longest scheme's. *Stricter than the extension*, as elsewhere in the vault: a number
//! must be a plain integer literal (`1.0` is refused) and a repeated key is refused.

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use serde::de::{Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::felt;
use crate::vault_budget::MAX_ARRAY_LENGTH;
use crate::vault_rules::seed_id;
use crate::vault_wire::{Account, Derivation};

/// `Number.MAX_SAFE_INTEGER`, the bound on `since` (`Number.isSafeInteger`).
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
/// `PQ_SCHEME_SHAPES[scheme].publicKeyFelts`: SLH-DSA-BLAKE2s-128s (1) and Falcon-512 (2).
const PUBLIC_KEY_FELTS: [(u8, usize); 2] = [(1, 2), (2, 29)];
/// The longest public key any scheme has; the parse stops past it.
const MAX_PUBLIC_KEY_FELTS: usize = 29;

/// A public key's felts, refused past `MAX_PUBLIC_KEY_FELTS` before it is built.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub(crate) struct PublicKey(Vec<String>);

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Felts;
        impl<'de> Visitor<'de> for Felts {
            type Value = PublicKey;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a post-quantum public key")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<PublicKey, A::Error> {
                let mut felts = Vec::new();
                while let Some(felt) = seq.next_element::<String>()? {
                    if felts.len() == MAX_PUBLIC_KEY_FELTS {
                        return Err(A::Error::custom("post-quantum public key too long"));
                    }
                    felts.push(felt);
                }
                Ok(PublicKey(felts))
            }
        }
        deserializer.deserialize_seq(Felts)
    }
}

/// `PqSignerRef`'s `origin`: how protection was turned on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum SignerOrigin {
    Created,
    Upgraded,
}

/// `PqSignerRef`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Signer {
    mode: u8,
    origin: SignerOrigin,
    public_key: PublicKey,
    scheme: u8,
}

/// `PqPendingActivation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Pending {
    mode: u8,
    public_key: PublicKey,
    scheme: u8,
    since: u64,
    transaction_hash: String,
}

/// One of the two maps, by account id: refused at its first repeated key (which `JSON.parse`
/// would take, the last one winning) and past `MAX_ARRAY_LENGTH` entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub(crate) struct ById<T>(BTreeMap<String, T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for ById<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Entries<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Entries<T> {
            type Value = ById<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("an object keyed by account id")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ById<T>, A::Error> {
                let mut entries = BTreeMap::new();
                while let Some((id, value)) = map.next_entry::<String, T>()? {
                    if entries.len() == MAX_ARRAY_LENGTH {
                        return Err(A::Error::custom("too many post-quantum entries"));
                    }
                    if entries.insert(id, value).is_some() {
                        return Err(A::Error::custom("repeated post-quantum entry"));
                    }
                }
                Ok(ById(entries))
            }
        }
        deserializer.deserialize_map(Entries(PhantomData))
    }
}

pub(crate) type Signers = ById<Signer>;
pub(crate) type PendingTurnOns = ById<Pending>;

impl<T> ById<T> {
    pub(crate) fn names(&self, account_id: &str) -> bool {
        self.0.contains_key(account_id)
    }
}

/// `isPqPublicKey`: exactly the scheme's length, every felt canonical (`isStarkFieldElement`
/// and `canonicalFelt(felt) === felt`). `isPqScheme` and `isPqMode` come with it.
fn is_key(scheme: u8, mode: u8, key: &PublicKey) -> bool {
    matches!(mode, 1 | 2)
        && PUBLIC_KEY_FELTS
            .iter()
            .any(|&(id, felts)| id == scheme && key.0.len() == felts)
        && key
            .0
            .iter()
            .all(|felt| felt::parse_canonical(felt).is_some())
}

/// `protectableIds`: the vault's own OpenZeppelin accounts on its own ladder.
fn is_protectable(account: &Account) -> bool {
    account.account_contract_type == "openzeppelin"
        && matches!(account.derivation, Derivation::StarknetBip44 { .. })
        && seed_id(account).is_none()
}

/// `validPqState`: each map absent, or naming only protectable accounts this vault holds, each
/// entry exact (`isPqSignerRef`, `isPqPendingActivation`).
pub(crate) fn is_valid(
    signers: Option<&Signers>,
    pending: Option<&PendingTurnOns>,
    accounts: &[Account],
) -> bool {
    let protectable = |id: &String| {
        accounts
            .iter()
            .any(|account| account.id == *id && is_protectable(account))
    };
    signers.is_none_or(|ById(entries)| {
        entries
            .iter()
            .all(|(id, s)| protectable(id) && is_key(s.scheme, s.mode, &s.public_key))
    }) && pending.is_none_or(|ById(entries)| {
        entries.iter().all(|(id, p)| {
            protectable(id)
                && is_key(p.scheme, p.mode, &p.public_key)
                && p.since <= MAX_SAFE_INTEGER
                && felt::parse(&p.transaction_hash).is_some()
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SLH_KEY: &str = r#"["0x1","0x2"]"#;

    #[test]
    fn a_signer_parses_only_in_its_exact_shape() {
        let ok = format!(r#"{{"mode":1,"origin":"upgraded","publicKey":{SLH_KEY},"scheme":1}}"#);
        let signer: Signer = serde_json::from_str(&ok).unwrap();
        assert!(is_key(signer.scheme, signer.mode, &signer.public_key));
        for refused in [
            format!(r#"{{"mode":1,"origin":"guessed","publicKey":{SLH_KEY},"scheme":1}}"#),
            format!(r#"{{"mode":1,"origin":"upgraded","publicKey":{SLH_KEY},"scheme":1,"x":1}}"#),
            format!(r#"{{"mode":1,"publicKey":{SLH_KEY},"scheme":1}}"#),
            format!(r#"{{"mode":"1","origin":"created","publicKey":{SLH_KEY},"scheme":1}}"#),
            format!(r#"{{"mode":1.0,"origin":"created","publicKey":{SLH_KEY},"scheme":1}}"#),
        ] {
            assert!(
                serde_json::from_str::<Signer>(&refused).is_err(),
                "{refused}"
            );
        }
    }

    #[test]
    fn a_key_is_its_schemes_length_in_canonical_felts() {
        let key = |felts: &[&str]| PublicKey(felts.iter().map(|f| f.to_string()).collect());
        let falcon: Vec<String> = (1..=29).map(|n| format!("0x{n:x}")).collect();
        let falcon: Vec<&str> = falcon.iter().map(String::as_str).collect();
        assert!(is_key(1, 1, &key(&["0x1", "0x2"])));
        assert!(is_key(2, 2, &key(&falcon)));
        assert!(!is_key(
            1,
            1,
            &key(&falcon[..2]
                .iter()
                .chain(["0x3"].iter())
                .copied()
                .collect::<Vec<_>>())
        ));
        assert!(!is_key(2, 1, &key(&["0x1", "0x2"])));
        assert!(!is_key(3, 1, &key(&["0x1", "0x2"])));
        assert!(!is_key(1, 3, &key(&["0x1", "0x2"])));
        assert!(!is_key(1, 1, &key(&["0x01", "0x2"])));
        assert!(!is_key(1, 1, &key(&["0xA", "0x2"])));
    }

    #[test]
    fn the_parse_stops_past_the_longest_key_and_the_entry_cap() {
        let felts = |count: usize| {
            let body: Vec<String> = (1..=count).map(|n| format!(r#""0x{n:x}""#)).collect();
            format!("[{}]", body.join(","))
        };
        assert!(serde_json::from_str::<PublicKey>(&felts(MAX_PUBLIC_KEY_FELTS)).is_ok());
        assert!(serde_json::from_str::<PublicKey>(&felts(MAX_PUBLIC_KEY_FELTS + 1)).is_err());
        let signer = format!(r#"{{"mode":1,"origin":"created","publicKey":{SLH_KEY},"scheme":1}}"#);
        let map = |count: usize| {
            let body: Vec<String> = (1..=count)
                .map(|n| format!(r#""SN_MAIN:0x{n:x}":{signer}"#))
                .collect();
            format!("{{{}}}", body.join(","))
        };
        assert!(serde_json::from_str::<Signers>(&map(MAX_ARRAY_LENGTH)).is_ok());
        assert!(serde_json::from_str::<Signers>(&map(MAX_ARRAY_LENGTH + 1)).is_err());
        let twice = format!(r#"{{"SN_MAIN:0x1":{signer},"SN_MAIN:0x1":{signer}}}"#);
        assert!(serde_json::from_str::<Signers>(&twice).is_err());
    }

    // P18's chokepoint: once a signer or a pending turn-on names an operated record, the one
    // Stark signer refuses it (today the vault keeps every such account, so only this reaches it).
    #[test]
    fn the_stark_signer_refuses_a_protected_or_turning_on_account() {
        use crate::account_store::VaultPayload;
        use crate::networks::NetworkId;
        use crate::wallet_accounts::sign_for;

        let phrase = "habit hope tip crystal because grunt nation idea electric witness alert like";
        let mut payload = VaultPayload::new(phrase.into(), Some(NetworkId::Sepolia)).unwrap();
        let record = payload.accounts[0].clone();
        assert!(sign_for(&payload, &record, "0x1").is_ok());

        let signer =
            format!(r#"{{"mode":1,"origin":"upgraded","publicKey":{SLH_KEY},"scheme":1}}"#);
        payload.kept.pq_signers =
            Some(serde_json::from_str(&format!(r#"{{"{}":{signer}}}"#, record.id)).unwrap());
        assert!(sign_for(&payload, &record, "0x1").is_err());

        let key: Vec<String> = (1..=29).map(|n| format!(r#""0x{n:x}""#)).collect();
        let pending = format!(
            r#"{{"{}":{{"mode":2,"publicKey":[{}],"scheme":2,"since":1,"transactionHash":"0x1"}}}}"#,
            record.id,
            key.join(",")
        );
        payload.kept.pq_signers = None;
        payload.kept.pq_pending = Some(serde_json::from_str(&pending).unwrap());
        assert!(sign_for(&payload, &record, "0x1").is_err());
    }
}
