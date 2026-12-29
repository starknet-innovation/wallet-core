//! Verification of a fetched (or re-read) flag document (`verify.ts`, `canonical.ts`). Order
//! matters and is the extension's: size, JSON and envelope shape, trusted key id, Ed25519 over
//! the canonical payload, schema, the full payload, channel, rollback, then the time window.
//! Nothing in the payload is read before the signature verifies against a bundled key.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};

use super::contract::{parse_payload, Channel, FlagPayload, SCHEMA_VERSION};
use crate::js::json::{self, JsValue};
use crate::js::num::{is_safe_integer, number_to_string, utf16_cmp};

const MAX_DEPTH: usize = 16;
const SIGNATURE_CHARS: usize = 86;
const ENVELOPE_KEYS: [&str; 3] = ["keyId", "payload", "signature"];
/// Tolerated clock skew for an `issuedAt` slightly in the future.
pub(super) const MAX_CLOCK_SKEW_MS: f64 = 300_000.0;

/// Why a document was refused (`FlagRejection`). Carries no document content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    BadSignature,
    Expired,
    Malformed,
    NotYetValid,
    Rollback,
    TooLarge,
    UnknownKey,
    WrongChannel,
    WrongSchema,
}

impl Rejection {
    /// The extension's spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BadSignature => "bad-signature",
            Self::Expired => "expired",
            Self::Malformed => "malformed",
            Self::NotYetValid => "not-yet-valid",
            Self::Rollback => "rollback",
            Self::TooLarge => "too-large",
            Self::UnknownKey => "unknown-key",
            Self::WrongChannel => "wrong-channel",
            Self::WrongSchema => "wrong-schema",
        }
    }
}

/// `FlagVerification`. A `Stale` document passed every check but its time window: it is never
/// applied as current, and is read only for its kills when it is the last one accepted.
#[derive(Debug, Clone, PartialEq)]
pub enum Verification {
    Ok(FlagPayload),
    /// `Expired` or `NotYetValid`, with the payload.
    Stale(Rejection, FlagPayload),
    Rejected(Rejection),
}

/// The bundled verification keys by key id (`importTrustedFlagKeys`).
#[derive(Debug, Clone, Default)]
pub struct TrustedKeys(Vec<(String, VerifyingKey)>);

impl TrustedKeys {
    /// Imports `keyId -> base64url raw 32-byte key`. Any malformed entry is a build defect: the
    /// whole set is dropped, so every document reads `unknown-key` and the wallet keeps its
    /// bundled defaults.
    pub fn import(keys: &[(&str, &str)]) -> Self {
        let imported: Option<Vec<_>> = keys
            .iter()
            .map(|(id, encoded)| {
                let raw: [u8; 32] = decode_base64url(encoded)?.try_into().ok()?;
                let key = VerifyingKey::from_bytes(&raw).ok()?;
                is_key_id(id).then(|| ((*id).to_owned(), key))
            })
            .collect();
        Self(imported.unwrap_or_default())
    }

    /// The imported key ids, in bundle order.
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|(id, _)| id.as_str())
    }

    fn get(&self, id: &str) -> Option<&VerifyingKey> {
        self.0.iter().find(|(k, _)| k == id).map(|(_, key)| key)
    }
}

/// `^[a-z0-9][a-z0-9-]{0,31}$`.
fn is_key_id(id: &str) -> bool {
    let b = id.as_bytes();
    (1..=32).contains(&b.len())
        && b.iter()
            .enumerate()
            .all(|(i, &c)| c.is_ascii_lowercase() || c.is_ascii_digit() || (i > 0 && c == b'-'))
}

/// `decodeBase64url`: strict unpadded base64url, so one value has exactly one spelling.
pub fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    // The engine refuses padding, foreign characters and stray trailing bits.
    URL_SAFE_NO_PAD.decode(input).ok()
}

/// `canonicalBytes` as text: keys sorted by UTF-16 code unit, no whitespace, strings as
/// `JSON.stringify` writes them, safe integers only (`-0` as `0`), at most 16 levels deep.
/// `None` outside that value space, so a payload the signer could not have produced never
/// reaches the verifier.
pub fn canonical_json(value: &JsValue) -> Option<String> {
    let mut out = String::new();
    encode(value, 0, &mut out).then_some(out)
}

fn string(value: &str) -> String {
    serde_json::Value::String(value.to_owned()).to_string()
}

fn encode(value: &JsValue, depth: usize, out: &mut String) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    match value {
        JsValue::Null => out.push_str("null"),
        JsValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsValue::String(s) => out.push_str(&string(s)),
        // `-0 + 0` is `+0`, which the extension writes for `-0`.
        JsValue::Number(n) if is_safe_integer(*n) => out.push_str(&number_to_string(*n + 0.0)),
        JsValue::Number(_) => return false,
        JsValue::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if !encode(item, depth + 1, out) {
                    return false;
                }
            }
            out.push(']');
        }
        JsValue::Object(entries) => {
            let mut sorted: Vec<&(String, JsValue)> = entries.iter().collect();
            sorted.sort_by(|a, b| utf16_cmp(&a.0, &b.0));
            out.push('{');
            for (i, (key, item)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&string(key));
                out.push(':');
                if !encode(item, depth + 1, out) {
                    return false;
                }
            }
            out.push('}');
        }
    }
    true
}

/// `verifyFlagDocument`: one document's text against the bundled keys and the wallet's channel.
/// `min_sequence` is the last accepted sequence (lower is a rollback, equal a refetch).
pub fn verify_document(
    keys: &TrustedKeys,
    channel: Channel,
    max_bytes: usize,
    text: &str,
    min_sequence: u64,
    now_ms: f64,
) -> Verification {
    use Rejection::*;
    if text.len() > max_bytes {
        return Verification::Rejected(TooLarge);
    }
    let Some(envelope) = json::parse(text) else {
        return Verification::Rejected(Malformed);
    };
    let shaped = envelope
        .as_object()
        .is_some_and(|e| e.iter().all(|(k, _)| ENVELOPE_KEYS.contains(&k.as_str())));
    let key_id = envelope.get("keyId").and_then(JsValue::as_str);
    let signature = envelope.get("signature").and_then(JsValue::as_str);
    let (Some(payload), Some(key_id), Some(signature), true) =
        (envelope.get("payload"), key_id, signature, shaped)
    else {
        return Verification::Rejected(Malformed);
    };
    let signature_shaped = signature.len() == SIGNATURE_CHARS
        && signature
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !is_key_id(key_id) || !signature_shaped {
        return Verification::Rejected(Malformed);
    }
    let Some(key) = keys.get(key_id) else {
        return Verification::Rejected(UnknownKey);
    };
    let message = canonical_json(payload);
    let proof = decode_base64url(signature).and_then(|s| <[u8; 64]>::try_from(s).ok());
    let (Some(message), Some(proof)) = (message, proof) else {
        return Verification::Rejected(Malformed);
    };
    if key
        .verify_strict(message.as_bytes(), &Signature::from_bytes(&proof))
        .is_err()
    {
        return Verification::Rejected(BadSignature);
    }
    if payload.as_object().is_some()
        && payload.get("schema").and_then(JsValue::as_f64) != Some(SCHEMA_VERSION)
    {
        return Verification::Rejected(WrongSchema);
    }
    let Some(payload) = parse_payload(payload) else {
        return Verification::Rejected(Malformed);
    };
    if payload.channel != channel {
        return Verification::Rejected(WrongChannel);
    }
    // Rollback first, so an older copy never qualifies to keep its kills.
    if payload.sequence < min_sequence {
        return Verification::Rejected(Rollback);
    }
    if payload.issued_at > now_ms + MAX_CLOCK_SKEW_MS {
        return Verification::Stale(NotYetValid, payload);
    }
    if now_ms >= payload.expires_at {
        return Verification::Stale(Expired, payload);
    }
    Verification::Ok(payload)
}
