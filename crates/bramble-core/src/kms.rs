//! Mobile's glue over `wallet_core::kms`, which owns key custody: it validates inputs before they
//! reach Krusty and re-checks outputs before they leave (the extension's
//! `packages/platform/kms-krusty/src/adapter.ts`). What stays here is Bramble's: the UniFFI shape
//! of the core's `Ladder` (which key tree an account walks), the import form's phrase
//! normalisation. The OpenZeppelin account version this wallet deploys is the crate's
//! `OZ_ACCOUNT_VERSION`, its class `catalogs::account_address`'s.
//!
//! Private keys are derived per call (an imported account's is the one its vault sealed), held in
//! the zeroizing `SecretFelt` (Krusty's, re-exported by `wallet_core`), and never returned to a
//! caller outside this crate.

use wallet_core::Felt;
use wallet_core::SecretFelt;
use zeroize::Zeroizing;

use crate::felt;
use crate::CoreError;

pub use wallet_core::{generate_mnemonic, validate_mnemonic, StarkSignature as Signature};

/// A felt the shared core returned as canonical text, back as a `Felt`.
#[cfg(any(test, feature = "testing"))]
fn parsed(text: &str, operation: &str) -> Result<Felt, CoreError> {
    felt::parse(text).ok_or_else(|| CoreError::Kms {
        operation: operation.into(),
    })
}

/// Normalises phrase text the way the extension's import form does: lowercase words, single spaces.
/// Written into one buffer sized up front, so no copy of the phrase is left unzeroized by a
/// reallocation; each word's lowercasing (`str::to_lowercase`, for its final-sigma rule) is
/// zeroized too.
pub fn normalise_phrase(phrase: &str) -> Zeroizing<String> {
    // `char::to_lowercase` spells every character in as many bytes as `str::to_lowercase` does.
    let lowered = |word: &str| -> usize {
        word.chars()
            .flat_map(char::to_lowercase)
            .map(char::len_utf8)
            .sum()
    };
    let words = || phrase.split_whitespace();
    let size = words().map(|word| lowered(word) + 1).sum::<usize>();
    let mut out = Zeroizing::new(String::with_capacity(size));
    for word in words() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&Zeroizing::new(word.to_lowercase()));
    }
    out
}

// The type is `wallet_core`'s; its UniFFI shape (and the docs the bindings carry) is declared
// here, and the names the vault stores are `account_store::stored_ladder`'s.
pub use wallet_core::accounts::Ladder;

/// Which key tree an account's index walks (the extension's issue 505). Each wallet app steps a
/// different field, so one index names a different key on each; an account record keeps the path
/// it was derived on, and every key is derived through it.
#[uniffi::remote(Enum)]
pub enum Ladder {
    /// This wallet's own ladder, `m/44'/9004'/index'/0/0`: the extension's `starknet-bip44` on
    /// the hardened account field. Every account this wallet creates is on it.
    Account,
    /// Braavos's ladder, `m/44'/9004'/0'/0/index`: `starknet-bip44` on the address field.
    Address,
    /// Ready (Argent X), the extension's `argentx-bip44`: the Ethereum key at `m/44'/60'/0'/0/0`
    /// seeds `m/44'/9004'/0'/0/index`. Ready takes no BIP-39 passphrase, so neither does this.
    ArgentX,
}

/// Derives the Starknet signing key at `index` on `path`, for the test hooks; the wallet's
/// account keys go through `account_store::VaultPayload::signing_key`.
#[cfg(any(test, feature = "testing"))]
pub(crate) fn private_key(
    phrase: &str,
    passphrase: Option<&str>,
    path: Ladder,
    index: u32,
) -> Result<SecretFelt, CoreError> {
    Ok(wallet_core::account_key(phrase, passphrase, path, index)?)
}

/// The account public key at `index` on `path`, shared by every family on that coordinate. The
/// signing key is derived and dropped inside the shared core; only the public key leaves.
pub(crate) fn public_key(
    phrase: &str,
    passphrase: Option<&str>,
    path: Ladder,
    index: u32,
) -> Result<Felt, CoreError> {
    Ok(wallet_core::account_public_key(
        phrase, passphrase, path, index,
    )?)
}

/// Signs a message hash with deterministic RFC-6979 Stark ECDSA under an account's key
/// (`account_store::VaultPayload::signing_key`).
pub(crate) fn sign_hash(key: &SecretFelt, message_hash: &str) -> Result<Signature, CoreError> {
    Ok(wallet_core::sign_stark_hash(key, message_hash)?)
}

/// The account's STRK20 viewing key scoped to `"<chain_id>:<pool>"`, exactly as the extension's
/// adapter (`deriveStrk20ViewingKey`), zeroizing, from the account's key (derived per call, or
/// an imported account's sealed one, as the extension's `deriveVaultStrk20ViewingKey` reads it
/// from `signingKeys`). The shared core holds both scope values to canonical non-zero felts and
/// the result to a usable scalar.
pub(crate) fn scoped_viewing_key(
    key: &SecretFelt,
    chain_id: &str,
    pool_address: &str,
) -> Result<SecretFelt, CoreError> {
    Ok(wallet_core::derive_strk20_viewing_key(
        key,
        chain_id,
        pool_address,
    )?)
}

/// A multisig's shared STRK20 viewing key, as the extension's `freshKey`: scoped from the first
/// key of a throwaway phrase, both dropped here, so co-owners can only receive it as a gift wrap.
pub(crate) fn fresh_viewing_key(
    chain_id: &str,
    pool_address: &str,
) -> Result<Zeroizing<String>, CoreError> {
    let phrase = generate_mnemonic(24)?;
    let pair = wallet_core::derive_starknet_keypair(&phrase, 0, 0, None)?;
    let key = scoped_viewing_key(&pair.private_key, chain_id, pool_address)?;
    Ok(Zeroizing::new(felt::canonical(key.expose_secret())))
}

/// The public viewing key this wallet would register for one account in one pool
/// (`previewStrk20ViewingPublicKey`), so recovery can compare it with the key the pool holds.
/// The viewing key is derived inside this call and only its public x-coordinate leaves it.
#[cfg(any(test, feature = "testing"))]
pub fn scoped_viewing_public_key(
    phrase: &str,
    passphrase: Option<&str>,
    path: Ladder,
    account_index: u32,
    chain_id: &str,
    pool_address: &str,
) -> Result<Felt, CoreError> {
    let key = private_key(phrase, passphrase, path, account_index)?;
    let viewing_key = scoped_viewing_key(&key, chain_id, pool_address)?;
    parsed(
        &wallet_core::stark_public_key(&viewing_key)?,
        "viewing public key",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHRASE: &str =
        "habit hope tip crystal because grunt nation idea electric witness alert like";

    // Audit L4: the same text as lowercasing and joining the words, in one buffer that never grew.
    #[test]
    fn normalise_phrase_fills_one_presized_buffer() {
        for text in [
            "",
            "  ",
            PHRASE,
            " Habit\tHOPE\n tip ",
            "ΟΔΟΣ İstanbul ǅ ΣΑΣ Σ",
        ] {
            let joined = text
                .split_whitespace()
                .map(str::to_lowercase)
                .collect::<Vec<_>>()
                .join(" ");
            let out = normalise_phrase(text);
            assert_eq!(*out, joined);
            assert!(out.is_empty() || out.capacity() == out.len() + 1, "{text}");
        }
    }

    #[test]
    fn the_bip39_passphrase_bound_is_the_extensions() {
        // 1,024 UTF-16 units (`wallet-model/preferences/passphrase.ts`), not bytes.
        let at_bound = "é".repeat(1_024);
        assert!(private_key(PHRASE, Some(&at_bound), Ladder::Account, 0).is_ok());
        let over = "p".repeat(1_025);
        assert!(matches!(
            private_key(PHRASE, Some(&over), Ladder::Account, 0),
            Err(CoreError::InvalidInput { .. })
        ));
        assert!(private_key(PHRASE, Some("p"), Ladder::ArgentX, 0).is_err());
    }
}
