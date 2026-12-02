//! A small secret record kept beside the vault rather than inside it: sealed under the vault's
//! data-encryption key (DEK) with AES-256-GCM, bound to the vault's lineage and to a scope naming
//! the record's purpose. The extension keeps such records as separate encrypted blobs (its
//! multisig-origin ledger, `multisig-grants.ts`) so that a record the vault schema does not name
//! never has to enter it, and an older build still opens the vault.
//!
//! The same mechanism as the vault's payload (`container::SealedPayload`, a fresh IV and commit
//! per write), under a scope of the caller's that must not be one of the container's own, so a
//! side file can never be opened as the payload, a slot, or another side file. Without the DEK
//! (a locked wallet) nothing here can be read or written.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use zeroize::Zeroizing;

use crate::container::{SealedPayload, BIOMETRIC_SCOPE, DEK_SCOPE, PAYLOAD_SCOPE, V1_SCOPE};
use crate::envelope::{additional_data, aead_open, aead_seal, decode, random};
use crate::Error;

fn invalid() -> Error {
    Error::storage("side file is invalid")
}

/// Whether `scope` may name a side file: non-empty, free of NUL (the additional data joins its
/// parts with NUL, so one could stand for another scope's), and none of the container's own.
fn is_side_scope(scope: &str) -> bool {
    !scope.is_empty()
        && !scope.contains('\0')
        && ![V1_SCOPE, DEK_SCOPE, PAYLOAD_SCOPE, BIOMETRIC_SCOPE].contains(&scope)
}

/// Seals `plaintext` under `dek` for the vault of `lineage`, as a side file of `scope`. Fails
/// for a scope the container itself uses.
pub fn seal(
    dek: &[u8; 32],
    lineage: &str,
    scope: &str,
    plaintext: &[u8],
) -> Result<SealedPayload, Error> {
    if !is_side_scope(scope) {
        return Err(Error::invalid("side file scope is reserved"));
    }
    let iv: [u8; 12] = random()?;
    let commit = BASE64.encode(random::<16>()?);
    let aad = additional_data(scope, lineage, &commit);
    Ok(SealedPayload {
        scope: scope.into(),
        iv: BASE64.encode(iv),
        commit,
        data: BASE64.encode(aead_seal(dek, &iv, &aad, plaintext)?),
    })
}

/// Opens a side file sealed by [`seal`] under the same `dek`, `lineage` and `scope`. Anything
/// else (another scope, another vault, an edited byte) fails closed as an invalid side file.
pub fn open(
    dek: &[u8; 32],
    lineage: &str,
    scope: &str,
    sealed: &SealedPayload,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !is_side_scope(scope) || sealed.scope != scope || decode::<16>(&sealed.commit).is_none() {
        return Err(invalid());
    }
    let (Some(iv), Ok(data)) = (decode::<12>(&sealed.iv), BASE64.decode(&sealed.data)) else {
        return Err(invalid());
    };
    let aad = additional_data(scope, lineage, &sealed.commit);
    aead_open(dek, &iv, &aad, &data).ok_or_else(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINEAGE: &str = "0123456789abcdef0123456789abcdef";
    const SCOPE: &str = "test.side.v1";

    #[test]
    fn opens_only_what_it_sealed() {
        let dek = [7u8; 32];
        let sealed = seal(&dek, LINEAGE, SCOPE, b"{\"a\":1}").unwrap();
        assert_eq!(
            open(&dek, LINEAGE, SCOPE, &sealed).unwrap().as_slice(),
            b"{\"a\":1}"
        );
        // Another key, vault, or scope opens nothing.
        assert!(open(&[8u8; 32], LINEAGE, SCOPE, &sealed).is_err());
        assert!(open(&dek, "fedcba9876543210fedcba9876543210", SCOPE, &sealed).is_err());
        assert!(open(&dek, LINEAGE, "test.other.v1", &sealed).is_err());
        // A relabelled scope fails too: the scope is in the additional data.
        let relabelled = SealedPayload {
            scope: "test.other.v1".into(),
            ..sealed.clone()
        };
        assert!(open(&dek, LINEAGE, "test.other.v1", &relabelled).is_err());
        let mut edited = sealed.clone();
        edited.commit = BASE64.encode([1u8; 16]);
        assert!(open(&dek, LINEAGE, SCOPE, &edited).is_err());
        // Each seal draws a fresh IV.
        assert_ne!(seal(&dek, LINEAGE, SCOPE, b"x").unwrap().iv, sealed.iv);
    }

    #[test]
    fn refuses_the_containers_own_scopes() {
        let dek = [7u8; 32];
        for scope in [
            "",
            "test\0side",
            V1_SCOPE,
            DEK_SCOPE,
            PAYLOAD_SCOPE,
            BIOMETRIC_SCOPE,
        ] {
            assert!(seal(&dek, LINEAGE, scope, b"x").is_err(), "{scope}");
        }
        // The vault's own payload never opens as a side file of its scope.
        let sealed = seal(&dek, LINEAGE, SCOPE, b"x").unwrap();
        let as_payload = SealedPayload {
            scope: PAYLOAD_SCOPE.into(),
            ..sealed
        };
        assert!(open(&dek, LINEAGE, PAYLOAD_SCOPE, &as_payload).is_err());
    }
}
