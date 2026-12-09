//! The bramble-ff v1 payload as the wallet reads it (`contract.ts`): a closed-world validator.
//! Every object is checked for exact keys, so an unknown field at any level is a refusal. Flag
//! keys the wallet does not know are valid on the wire and dropped by `evaluate`, because the
//! publisher serves several wallet versions from one document.

use crate::history::time::parse_iso_timestamp;
use crate::js::json::JsValue;
use crate::js::num::is_safe_integer;

/// The only document schema this build understands.
pub const SCHEMA_VERSION: f64 = 1.0;
/// Rollout in basis points: 10000 is everyone.
pub const MAX_ROLLOUT: u32 = 10_000;

const MAX_FLAGS: usize = 64;
const MAX_FLAG_KEY_LENGTH: usize = 64;
const MAX_TTL_MS: f64 = 90.0 * 86_400_000.0;
// `Date.UTC` maps years 0-99 to 1900-1999, so the extension refuses any year before 2000.
const MIN_TIMESTAMP_YEAR: u32 = 2000;
const PAYLOAD_KEYS: [&str; 6] = [
    "channel",
    "expiresAt",
    "flags",
    "issuedAt",
    "schema",
    "sequence",
];
const RULE_KEYS: [&str; 5] = ["chains", "enabled", "maxVersion", "minVersion", "rollout"];

/// A publisher release channel (`FlagChannel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Production,
    Beta,
    Development,
}

impl Channel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Beta => "beta",
            Self::Development => "development",
        }
    }

    fn read(value: &JsValue) -> Option<Self> {
        match value.as_str()? {
            "production" => Some(Self::Production),
            "beta" => Some(Self::Beta),
            "development" => Some(Self::Development),
            _ => None,
        }
    }
}

/// A chain a rule may target (`FlagChain`). Custom networks and devnet never match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagChain {
    SnMain,
    SnSepolia,
}

impl FlagChain {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SnMain => "SN_MAIN",
            Self::SnSepolia => "SN_SEPOLIA",
        }
    }

    fn read(value: &JsValue) -> Option<Self> {
        match value.as_str()? {
            "SN_MAIN" => Some(Self::SnMain),
            "SN_SEPOLIA" => Some(Self::SnSepolia),
            _ => None,
        }
    }
}

/// One remote rule after validation (`FlagRule`).
#[derive(Debug, Clone, PartialEq)]
pub struct FlagRule {
    pub enabled: bool,
    pub chains: Option<Vec<FlagChain>>,
    pub min_version: Option<String>,
    pub max_version: Option<String>,
    pub rollout: Option<u32>,
}

/// A signed, validated payload (`FlagPayload`); times in epoch milliseconds.
#[derive(Debug, Clone, PartialEq)]
pub struct FlagPayload {
    pub channel: Channel,
    pub issued_at: f64,
    pub expires_at: f64,
    /// In the document's order; a repeated key holds its last rule (`JSON.parse`).
    pub flags: Vec<(String, FlagRule)>,
    pub sequence: u64,
}

impl FlagPayload {
    /// The rule for `key`, if the document has one.
    pub fn rule(&self, key: &str) -> Option<&FlagRule> {
        self.flags
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, rule)| rule)
    }
}

fn lower_or_digit(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

/// `isFlagKey`: `^[a-z][a-z0-9]*(\.[a-z][a-z0-9-]*){1,3}$`, at most 64 characters.
pub(crate) fn is_flag_key(key: &str) -> bool {
    let segments: Vec<&[u8]> = key.split('.').map(str::as_bytes).collect();
    key.len() <= MAX_FLAG_KEY_LENGTH
        && (2..=4).contains(&segments.len())
        && segments.iter().enumerate().all(|(i, s)| {
            s.first().is_some_and(u8::is_ascii_lowercase)
                && s[1..]
                    .iter()
                    .all(|&b| lower_or_digit(b) || (i > 0 && b == b'-'))
        })
}

/// `isFlagVersion`: strict `x.y.z`, each part `0` or up to six digits without a leading zero.
pub(crate) fn version_parts(value: &str) -> Option<[u32; 3]> {
    let mut parts = [0u32; 3];
    let mut pieces = value.split('.');
    for part in &mut parts {
        let piece = pieces.next()?;
        let digits = piece.as_bytes();
        let well_formed = !digits.is_empty()
            && digits.len() <= 6
            && digits.iter().all(u8::is_ascii_digit)
            && (digits[0] != b'0' || digits.len() == 1);
        if !well_formed {
            return None;
        }
        *part = piece.parse().ok()?;
    }
    pieces.next().is_none().then_some(parts)
}

/// `parseFlagTimestamp`: strict `YYYY-MM-DDTHH:MM:SSZ`, a real date and time, year 2000 on.
fn parse_timestamp(value: &JsValue) -> Option<f64> {
    let text = value.as_str()?;
    let b = text.as_bytes();
    let shaped = b.len() == 20
        && b.iter().enumerate().all(|(i, &c)| match i {
            4 | 7 => c == b'-',
            10 => c == b'T',
            13 | 16 => c == b':',
            19 => c == b'Z',
            _ => c.is_ascii_digit(),
        });
    if !shaped || text[..4].parse::<u32>().ok()? < MIN_TIMESTAMP_YEAR {
        return None;
    }
    parse_iso_timestamp(text)
}

/// `readInteger`: a safe integer in `[min, max]`.
fn read_integer(value: &JsValue, min: f64, max: f64) -> Option<f64> {
    value
        .as_f64()
        .filter(|&n| is_safe_integer(n) && n >= min && n <= max)
}

fn has_only(entries: &[(String, JsValue)], keys: &[&str]) -> bool {
    entries.iter().all(|(k, _)| keys.contains(&k.as_str()))
}

// An absent field is `Some(None)`; a present one that does not read is `None`.
fn optional<T>(value: Option<&JsValue>, read: impl Fn(&JsValue) -> Option<T>) -> Option<Option<T>> {
    value.map_or(Some(None), |v| read(v).map(Some))
}

fn read_chains(value: &JsValue) -> Option<Vec<FlagChain>> {
    let items = value.as_array()?;
    if items.is_empty() || items.len() > 2 {
        return None;
    }
    let chains: Vec<FlagChain> = items.iter().map(FlagChain::read).collect::<Option<_>>()?;
    (chains.len() < 2 || chains[0] != chains[1]).then_some(chains)
}

fn read_version(value: &JsValue) -> Option<String> {
    let text = value.as_str()?;
    version_parts(text).map(|_| text.to_owned())
}

fn parse_rule(value: &JsValue) -> Option<FlagRule> {
    value.as_object().filter(|e| has_only(e, &RULE_KEYS))?;
    let Some(JsValue::Bool(enabled)) = value.get("enabled") else {
        return None;
    };
    let min_version = optional(value.get("minVersion"), read_version)?;
    let max_version = optional(value.get("maxVersion"), read_version)?;
    if let (Some(min), Some(max)) = (&min_version, &max_version) {
        if version_parts(min) > version_parts(max) {
            return None;
        }
    }
    Some(FlagRule {
        enabled: *enabled,
        chains: optional(value.get("chains"), read_chains)?,
        min_version,
        max_version,
        rollout: optional(value.get("rollout"), |r| {
            read_integer(r, 0.0, f64::from(MAX_ROLLOUT)).map(|n| n as u32)
        })?,
    })
}

fn parse_flag_map(value: &JsValue) -> Option<Vec<(String, FlagRule)>> {
    let entries = value.as_object()?;
    if entries.len() > MAX_FLAGS {
        return None;
    }
    entries
        .iter()
        .map(|(key, rule)| Some((key.clone(), parse_rule(rule).filter(|_| is_flag_key(key))?)))
        .collect()
}

/// `parseFlagPayload`: the payload of a document whose signature already verified, or `None`
/// for any contract violation.
pub fn parse_payload(value: &JsValue) -> Option<FlagPayload> {
    value.as_object().filter(|e| has_only(e, &PAYLOAD_KEYS))?;
    if PAYLOAD_KEYS.iter().any(|k| value.get(k).is_none()) {
        return None;
    }
    if value.get("schema")?.as_f64() != Some(SCHEMA_VERSION) {
        return None;
    }
    let issued_at = parse_timestamp(value.get("issuedAt")?)?;
    let expires_at = parse_timestamp(value.get("expiresAt")?)?;
    if expires_at <= issued_at || expires_at - issued_at > MAX_TTL_MS {
        return None;
    }
    Some(FlagPayload {
        channel: Channel::read(value.get("channel")?)?,
        issued_at,
        expires_at,
        flags: parse_flag_map(value.get("flags")?)?,
        sequence: read_integer(value.get("sequence")?, 1.0, 9_007_199_254_740_991.0)? as u64,
    })
}
