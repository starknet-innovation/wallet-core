//! Remote feature flags: the extension's `packages/features/flags/src/` and
//! `apps/extension/src/background/flags/`, sans-IO. One signed document at one fixed URL
//! (`client`), verified against public keys the wallet bundles (`verify`: Ed25519 over canonical
//! JSON, then the closed-world payload contract in `contract`), and evaluated over the wallet's
//! catalog (`evaluate`): a remote document can lower a `kill-only` flag and decide a `toggle`
//! one, never add or remove a flag.
//!
//! The Ed25519 key here is the publisher's public key over public flag data. It is not wallet
//! key material and never touches the vault, Krusty or any signing path. Flags toggle code that
//! already ships; they never gate signing, keys, endpoints, addresses, fee ceilings or
//! permissions. The wallet's catalog, keys and URL are its own (`bramble-core`'s `flags.rs`).
//!
//! Local overrides (the extension's Settings > Experimental features) are not ported: no flag
//! allows one. A snapshot still reports `killed`, the overridable flags a remote kill pins off,
//! so the kill-beats-override order stays visible.

mod client;
mod contract;
mod evaluate;
mod verify;

pub use client::{FlagClient, FlagSnapshot, FlagSource};
pub use contract::{
    parse_payload, Channel, FlagChain, FlagPayload, FlagRule, MAX_ROLLOUT, SCHEMA_VERSION,
};
pub use evaluate::{draw_bucket, evaluate, flag_bucket, killed_defaults, kills, Targeting};
pub use verify::{
    canonical_json, decode_base64url, verify_document, Rejection, TrustedKeys, Verification,
};

/// How a remote document may move a known flag (`FlagRemoteMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteMode {
    /// Remote may turn the flag off, never on beyond its bundled default. The default.
    KillOnly,
    /// Remote decides, within its targeting rules.
    Toggle,
}

/// A flag the wallet knows (`KnownFlag`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownFlag {
    pub enabled: bool,
    pub remote: RemoteMode,
    /// Whether a person may override it locally. Only reported through `killed`.
    pub local_override: bool,
}

/// A wallet's flags: its catalog, keys and document, and where its state is stored.
#[derive(Debug, Clone, Copy)]
pub struct FlagPolicy {
    /// Every flag the wallet can read, by key; a remote document affects only these.
    pub catalog: &'static [(&'static str, KnownFlag)],
    /// The publisher channel the wallet accepts documents for.
    pub channel: Channel,
    /// The one document URL: fixed path, no query string.
    pub url: &'static str,
    /// Trusted Ed25519 public keys (base64url raw 32 bytes) by key id.
    pub trusted_keys: &'static [(&'static str, &'static str)],
    /// Minimum spacing between non-forced refreshes.
    pub refresh_ms: f64,
    /// Ceiling on a document, in UTF-8 bytes.
    pub max_document_bytes: usize,
    /// Where the last accepted document, its sequence and the last check are kept.
    pub state_file: &'static str,
    /// Where the install's rollout bucket is kept.
    pub bucket_file: &'static str,
}

#[cfg(test)]
mod tests;
