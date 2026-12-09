//! Audit L18: what mobile's exports hand out names no secret. `ffi_surface` reads every export
//! however it is spelled; here, each one mobile's build compiles is held to a list of the words a
//! secret goes by, over its name and what it hands out (a return value, or a foreign trait's
//! arguments), so a new export returning a phrase or a key under any of those names fails until
//! it is added below on purpose.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::ffi_surface::{exported_signatures, sources, Exported};

/// The names a secret goes by.
const SECRET_WORDS: [&str; 9] = [
    "private_key",
    "secret",
    "phrase",
    "words",
    "mnemonic",
    "viewing",
    "passphrase",
    "dek",
    "zeroizing",
];

/// The mobile exports allowed to match a secret word, each for its reason. Widen deliberately.
const ALLOWED: [&str; 7] = [
    // The recovery phrase, handed out only to be shown for backup: once at creation, and on a
    // reveal that re-checks the password (`RecoveryPhrase`, the one secret record in `records.rs`).
    "wallet.rs: create_wallet_on_network",
    "wallet.rs: create_wallet",
    "wallet.rs: reveal_recovery_phrase",
    // Named for what goes in, handing out none of it: the one raw key mobile takes, sealed into
    // the vault (`ffi_surface`'s import rule), and a bool or a strength rating.
    "key_import.rs: import_private_key",
    "ledger_wallet.rs: has_recovery_phrase",
    "mobile.rs: is_valid_recovery_phrase",
    "mobile.rs: passphrase_strength",
];

/// The first secret word in what `exported` hands out, or in its name.
fn secret_word(exported: &Exported) -> Option<&'static str> {
    let out = format!("{} {}", exported.name(), exported.outgoing()).to_lowercase();
    SECRET_WORDS.into_iter().find(|word| out.contains(word))
}

#[test]
fn no_mobile_export_hands_out_a_secret() {
    let mut matched = Vec::new();
    for (file, source) in sources() {
        for exported in exported_signatures(&source)
            .iter()
            .filter(|e| !e.extension_only)
        {
            if let Some(word) = secret_word(exported) {
                matched.push((format!("{file}: {}", exported.name()), word));
            }
        }
    }
    let unexpected: Vec<_> = matched
        .iter()
        .filter(|(at, _)| !ALLOWED.contains(&at.as_str()))
        .collect();
    assert!(
        unexpected.is_empty(),
        "exports handing out a secret word: {unexpected:?}"
    );
    assert_eq!(
        matched.len(),
        ALLOWED.len(),
        "an allowed export is gone: drop it here"
    );
}

/// Every spelling of the export attribute is scanned, and a secret under any of the names is
/// caught, not only `private_key`.
#[test]
fn every_export_spelling_is_scanned_and_held_to_the_rule() {
    let qualified =
        "#[::uniffi::export]\npub fn reveal_phrase() -> String {\n    String::new()\n}\n";
    let exported = exported_signatures(qualified);
    assert_eq!(exported.len(), 1);
    assert_eq!(secret_word(&exported[0]), Some("phrase"));
    let cfg_attr = "#[cfg_attr(feature = \"mobile\", uniffi::export(with_foreign))]\n\
                    pub trait Leak {\n    fn hand(&self, mnemonic: String);\n}\n";
    let exported = exported_signatures(cfg_attr);
    assert_eq!(exported.len(), 1);
    assert!(exported[0].foreign);
    assert_eq!(secret_word(&exported[0]), Some("mnemonic"));
    let plain = "#[uniffi::export]\nimpl WalletCore {\n    \
                 pub fn vault_phrase(&self) -> Result<Vec<String>, CoreError> {\n    }\n}\n";
    let exported = exported_signatures(plain);
    assert_eq!(exported.len(), 1);
    assert_eq!(secret_word(&exported[0]), Some("phrase"));
    let kept = "#[uniffi::export]\npub fn keep(&self) -> Zeroizing<String> {\n}\n";
    assert_eq!(
        secret_word(&exported_signatures(kept)[0]),
        Some("zeroizing")
    );
}
