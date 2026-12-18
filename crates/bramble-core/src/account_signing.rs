//! Signing by vault record: the gate every signature passes (`signing_record`), the Stark
//! signature (`sign_for`), and P18's composite for a protected account (`protected_signer`,
//! `protected_stark_half`, `pq_half`). Every key is resolved, used and wiped inside the call.
//!
//! P18: an account v15 records as protected signs nothing Stark-only (`sign_for` refuses it on
//! every lane). Only a send plan prepared with its signer (`Authorization::PostQuantum`) asks for
//! its two halves, each refused unless the record still signs with exactly that signer, and the
//! plan checks the post-quantum half against the recorded key before composing
//! `[1, scheme, (r, s)?, ...pq]`. Declare, multisig co-signing and STRK20 stay refused, as in the
//! extension (`PQ_SIGNING_METHODS`); SNIP-12, SNIP-9 and gasless, which the extension signs, are
//! refused until they are ported.

use wallet_core::accounts::pq::{self, PqSigner};

use crate::account_store::{StoredAccount, VaultPayload};
use crate::kms;
use crate::vault_pq::Protection;
use crate::CoreError;
use wallet_core::Felt;

fn invalid(reason: &str) -> CoreError {
    CoreError::InvalidInput {
        reason: reason.to_string(),
    }
}

/// Why a record cannot sign. Fixed variants; none carries input text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignRefusal {
    /// Unknown id, or the vault is still waiting for discovery (it holds no accounts).
    Unknown,
}

impl From<SignRefusal> for CoreError {
    fn from(refusal: SignRefusal) -> Self {
        invalid(match refusal {
            SignRefusal::Unknown => "unknown account",
        })
    }
}

/// The one gate before any signature: the record must exist in a vault that is not waiting for
/// discovery. Every family passes. The signature array a transaction carries is the plan's,
/// built for the record's family; a Ready or Braavos account's live class and signers are
/// checked on chain before any hash reaches this gate (`wallet_core::send::plan_probe`), and a Braavos
/// account that is not deployed signs only its own deployment (`docs/accounts.md` §2.7).
pub(crate) fn signing_record<'a>(
    payload: &'a VaultPayload,
    account_id: &str,
) -> Result<&'a StoredAccount, SignRefusal> {
    if payload.recovery_pending() {
        return Err(SignRefusal::Unknown);
    }
    payload.record(account_id).ok_or(SignRefusal::Unknown)
}

/// Signs `message_hash` with the record's key (at its index on its ladder, or the imported key
/// its vault sealed) and checks the signer is the record's public key, so a record that no longer
/// matches its key can never sign. The key is resolved, used, and wiped inside this call. P18's
/// chokepoint: a quantum-protected account (`Kept::quantum_protected`) signs nothing Stark-only;
/// its composite's Stark half is `protected_stark_half`'s.
pub(crate) fn sign_for(
    payload: &VaultPayload,
    record: &StoredAccount,
    message_hash: &str,
) -> Result<kms::Signature, CoreError> {
    if payload.kept.quantum_protected(&record.id) {
        return Err(invalid("a quantum-protected account is refused"));
    }
    stark_half(payload, record, message_hash)
}

/// The unchecked Stark signature both gates above share. Private: a caller reaching it directly
/// would skip the P18 chokepoint.
fn stark_half(
    payload: &VaultPayload,
    record: &StoredAccount,
    message_hash: &str,
) -> Result<kms::Signature, CoreError> {
    let (pair, _) = payload.signing_key(record)?;
    let signature = kms::sign_hash(&pair.private_key, message_hash)?;
    if signature.public_key != record.public_key {
        return Err(CoreError::Kms {
            operation: "sign".into(),
        });
    }
    Ok(signature)
}

/// The signer `record` signs with here, if v15 records one mobile signs (`Protection::Signs`).
pub(crate) fn protected_signer(payload: &VaultPayload, record: &StoredAccount) -> Option<PqSigner> {
    match payload.kept.protection(&record.id, record.network()) {
        Protection::Signs(signer) => Some(signer),
        Protection::None | Protection::Held => None,
    }
}

fn require_signer(
    payload: &VaultPayload,
    record: &StoredAccount,
    signer: &PqSigner,
) -> Result<(), CoreError> {
    if protected_signer(payload, record).as_ref() == Some(signer) {
        Ok(())
    } else {
        Err(invalid("quantum protection changed"))
    }
}

/// The Stark half of `record`'s composite, for a plan prepared with `signer`.
pub(crate) fn protected_stark_half(
    payload: &VaultPayload,
    record: &StoredAccount,
    signer: &PqSigner,
    message_hash: &str,
) -> Result<kms::Signature, CoreError> {
    require_signer(payload, record, signer)?;
    stark_half(payload, record, message_hash)
}

/// The post-quantum half of `record`'s composite, for a plan prepared with `signer`: Krusty
/// signs with the phrase's key for `signer`'s scheme at the record's index. Only a phrase record
/// is ever protected (`vault_pq::is_protectable`).
pub(crate) fn pq_half(
    payload: &VaultPayload,
    record: &StoredAccount,
    signer: &PqSigner,
    message_hash: &Felt,
) -> Result<Vec<Felt>, CoreError> {
    require_signer(payload, record, signer)?;
    if record.phrase_path().is_none() {
        return Err(invalid("quantum protection changed"));
    }
    Ok(pq::sign_pq_hash(
        payload.phrase()?,
        signer.scheme,
        record.account_index,
        message_hash,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::networks::NetworkId;
    use wallet_core::accounts::pq::{PqMode, PqScheme};

    const PHRASE: &str =
        "habit hope tip crystal because grunt nation idea electric witness alert like";

    // Each half signs only for the signer the plan was prepared with: a signer changed or a
    // turn-on started since then refuses both, before any key is used.
    #[test]
    fn each_half_refuses_once_the_recorded_signer_changes() {
        let mut payload = VaultPayload::new(PHRASE.into(), Some(NetworkId::Sepolia)).unwrap();
        let record = payload.accounts[0].clone();
        let key = pq::pq_public_key(PHRASE, None, PqScheme::SlhDsa, 0).unwrap();
        let quoted: Vec<String> = key
            .iter()
            .map(|f| format!(r#""{}""#, crate::felt::canonical(f)))
            .collect();
        let signers = format!(
            r#"{{"{}":{{"mode":1,"origin":"upgraded","publicKey":[{}],"scheme":1}}}}"#,
            record.id,
            quoted.join(",")
        );
        payload.kept.pq_signers = Some(serde_json::from_str(&signers).unwrap());
        let signer = protected_signer(&payload, &record).unwrap();
        assert_eq!(signer.mode, PqMode::Hybrid);
        let hash = Felt::from(7_u8);
        assert!(protected_stark_half(&payload, &record, &signer, "0x7").is_ok());
        assert!(pq_half(&payload, &record, &signer, &hash).is_ok());

        let other = PqSigner {
            mode: PqMode::PqOnly,
            ..signer.clone()
        };
        assert!(protected_stark_half(&payload, &record, &other, "0x7").is_err());
        assert!(pq_half(&payload, &record, &other, &hash).is_err());

        let pending = format!(
            r#"{{"{}":{{"mode":1,"publicKey":[{}],"scheme":1,"since":1,"transactionHash":"0x1"}}}}"#,
            record.id,
            quoted.join(",")
        );
        payload.kept.pq_pending = Some(serde_json::from_str(&pending).unwrap());
        assert!(protected_stark_half(&payload, &record, &signer, "0x7").is_err());
        assert!(pq_half(&payload, &record, &signer, &hash).is_err());
    }
}
