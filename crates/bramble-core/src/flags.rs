//! Bramble's remote feature flags (`packages/features/flags/src/catalog.ts`): its catalog, the
//! publisher keys it trusts and the one document it reads, over `wallet-core`'s `flags`. Mobile
//! reads the extension's own document; it passes no version, so a version-gated rule never turns
//! a flag on here (and turns a kill-only flag off). A kill hides the journey's entry in the app;
//! the core refuses nothing.

use starknet_wallet_core::flags::{Channel, FlagPolicy, KnownFlag, RemoteMode};

/// `BUNDLED_FLAGS`, in the extension's key order. `swap.enabled` mirrors the swap that ships: the
/// publisher can kill it, never turn it on past this build. `pq.accounts` (Quantum protection,
/// P18) is mirrored as the extension bundles it, off with a remote toggle, so one publisher
/// document drives both; mobile has no create or signing path for a protected account yet, so an
/// app reads it as "on" only once it ships one (2026-12-14).
pub const BUNDLED_FLAGS: &[(&str, KnownFlag)] = &[
    (
        "pq.accounts",
        KnownFlag {
            enabled: false,
            remote: RemoteMode::Toggle,
            local_override: false,
        },
    ),
    (
        "swap.enabled",
        KnownFlag {
            enabled: true,
            remote: RemoteMode::KillOnly,
            local_override: false,
        },
    ),
];

/// `TRUSTED_FLAG_KEYS`: Ed25519 public keys (base64url, raw 32 bytes) by key id, as bramble-ff's
/// `keys/public-keys.json` lists them. Rotate as the extension does: add the new key in one
/// release, drop the old one in a later one.
pub const TRUSTED_FLAG_KEYS: &[(&str, &str)] = &[(
    "flags-2026-11",
    "csWr6YeIUsfNZ6XqC18YIG9wpkcMYNMLkdhUqrP0Az8",
)];

/// `FEATURE_FLAG_URL`: the production channel's document, fixed path, no query string.
pub const FEATURE_FLAG_URL: &str = "https://flags.bramble.fi/v1/production.json";

/// Bramble's flag client: 30 minutes between unforced refreshes, a 16 KiB document
/// (`HTTP_BODY_LIMITS.flagDocument`).
pub const FLAG_POLICY: FlagPolicy = FlagPolicy {
    catalog: BUNDLED_FLAGS,
    channel: Channel::Production,
    url: FEATURE_FLAG_URL,
    trusted_keys: TRUSTED_FLAG_KEYS,
    refresh_ms: 30.0 * 60_000.0,
    max_document_bytes: 16 * 1024,
    state_file: "feature-flags.json",
    bucket_file: "feature-flag-bucket.json",
};
