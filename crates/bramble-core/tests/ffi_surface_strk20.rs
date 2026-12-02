//! A multisig's STRK20 exports carry no proof bytes and no viewing scalar: the proof stays in
//! the device's store and is sent only by the core's relay write, and the viewing key is reached
//! only through the vault. Reads the exports as `ffi_surface` does.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::ffi_surface::{exported_signatures, sources};

#[test]
fn multisig_strk20_exports_carry_no_proof_or_viewing_key() {
    let mut seen = 0;
    for (file, source) in sources() {
        for exported in exported_signatures(&source) {
            if !file.starts_with("privacy/callsets") && !exported.name().contains("multisig_strk20")
            {
                continue;
            }
            seen += 1;
            for token in [
                "SecretFelt",
                "Zeroizing",
                "CallAndProof",
                "viewing",
                "scalar",
            ] {
                assert!(
                    !exported.signature.contains(token),
                    "{file}: `{}` carries {token}",
                    exported.signature
                );
            }
        }
    }
    assert!(
        seen >= 15,
        "the scan found only {seen} multisig STRK20 exports"
    );
}

/// The co-signing card's fields, named so a proof or key field cannot arrive unreviewed.
#[test]
fn the_callset_card_names_only_reviewed_fields() {
    let source = sources()
        .into_iter()
        .find(|(file, _)| file == "privacy/callsets.rs")
        .map(|(_, source)| source)
        .expect("callsets.rs");
    let body = source
        .split("pub struct Strk20CallSetReview {")
        .nth(1)
        .and_then(|rest| rest.split("\n}").next())
        .expect("Strk20CallSetReview");
    let fields: Vec<_> = body
        .lines()
        .filter_map(|line| line.trim().strip_prefix("pub "))
        .filter_map(|line| line.split(':').next())
        .collect();
    assert_eq!(
        fields,
        [
            "id",
            "account_id",
            "pool_address",
            "kind",
            "token_address",
            "amount",
            "recipient",
            "threshold",
            "signed",
            "prepared_here",
            "proof_ready",
            "fee_token_address",
            "fee_amount",
            "fee_recipient",
            "submitted",
            "offer",
            "refresh",
        ]
    );
}
