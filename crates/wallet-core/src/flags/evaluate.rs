//! Each known flag's value from the catalog, a verified payload and local targeting
//! (`evaluate.ts`). Pure and total: the catalog defines the output keys, so a document can
//! neither add a flag nor remove one, and no document yields the bundled defaults. Targeting
//! (install bucket, version, chain) stays on the device.

use super::contract::{version_parts, FlagPayload, FlagRule, MAX_ROLLOUT};
use super::{KnownFlag, RemoteMode};
use crate::js::num::utf16_cmp;

// The largest multiple of 10,000 under 2^32: draws at or above it are redrawn, so every bucket
// is equally likely.
const UNBIASED_LIMIT: u32 = (u32::MAX / MAX_ROLLOUT) * MAX_ROLLOUT;
// The extension redraws forever; a source this broken gets no bucket instead.
const MAX_DRAWS: usize = 64;

/// Local targeting inputs (`FlagTargeting`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Targeting<'a> {
    /// The install's bucket in `[0, 9999]`, or `None` when none could be drawn or stored: a rule
    /// whose outcome depends on its rollout then keeps the default, and a kill still applies.
    pub bucket: Option<u32>,
    /// The active chain id (`SN_MAIN`, ...), or `None` when unknown.
    pub chain: Option<&'a str>,
    /// The wallet's `x.y.z` version, or `None`.
    pub version: Option<&'a str>,
}

/// FNV-1a over the key's UTF-16 code units, so flags at the same rollout pick different installs.
fn flag_offset(key: &str) -> u32 {
    key.encode_utf16().fold(0x811c_9dc5u32, |hash, unit| {
        (hash ^ u32::from(unit)).wrapping_mul(0x0100_0193)
    }) % MAX_ROLLOUT
}

/// `flagBucket`: the install's rollout position for one flag, in `[0, 9999]`.
pub fn flag_bucket(key: &str, bucket: u32) -> u32 {
    (bucket + flag_offset(key)) % MAX_ROLLOUT
}

/// `drawInstallBucket` over `next`, a source of uniform `u32`s: rejection sampling into
/// `[0, 9999]`. `None` when the source fails.
pub fn draw_bucket(mut next: impl FnMut() -> Option<u32>) -> Option<u32> {
    (0..MAX_DRAWS)
        .map_while(|_| next())
        .find(|&word| word < UNBIASED_LIMIT)
        .map(|word| word % MAX_ROLLOUT)
}

fn version_matches(rule: &FlagRule, version: Option<&str>) -> bool {
    if rule.min_version.is_none() && rule.max_version.is_none() {
        return true;
    }
    let Some(version) = version.and_then(version_parts) else {
        return false;
    };
    let bound = |b: &Option<String>| b.as_deref().and_then(version_parts);
    bound(&rule.min_version).is_none_or(|min| version >= min)
        && bound(&rule.max_version).is_none_or(|max| version <= max)
}

fn rule_on(key: &str, rule: &FlagRule, targeting: &Targeting) -> bool {
    rule.enabled
        && rule.rollout.is_none_or(|rollout| {
            targeting
                .bucket
                .is_some_and(|b| flag_bucket(key, b) < rollout)
        })
        && version_matches(rule, targeting.version)
        && rule.chains.as_ref().is_none_or(|chains| {
            targeting
                .chain
                .is_some_and(|chain| chains.iter().any(|c| c.as_str() == chain))
        })
}

/// `evaluateFlags`: every catalog flag, in catalog order. A flag without a rule keeps its
/// default; `kill-only` can only be lowered, `toggle` takes the remote decision. A rollout that
/// cannot be decided without a bucket keeps the default.
pub fn evaluate(
    catalog: &[(&str, KnownFlag)],
    payload: Option<&FlagPayload>,
    targeting: &Targeting,
) -> Vec<(String, bool)> {
    catalog
        .iter()
        .map(|(key, known)| {
            let rule = payload.and_then(|p| p.rule(key));
            let value = match rule {
                None => known.enabled,
                Some(rule)
                    if rule.enabled && rule.rollout.is_some() && targeting.bucket.is_none() =>
                {
                    known.enabled
                }
                Some(rule) => {
                    let on = rule_on(key, rule, targeting);
                    match known.remote {
                        RemoteMode::Toggle => on,
                        RemoteMode::KillOnly => known.enabled && on,
                    }
                }
            };
            ((*key).to_owned(), value)
        })
        .collect()
}

/// `flagKills`: catalog flags the payload kills outright (`enabled: false`), sorted.
pub fn kills(catalog: &[(&str, KnownFlag)], payload: Option<&FlagPayload>) -> Vec<String> {
    let Some(payload) = payload else {
        return Vec::new();
    };
    let mut killed: Vec<String> = catalog
        .iter()
        .filter(|(key, _)| payload.rule(key).is_some_and(|rule| !rule.enabled))
        .map(|(key, _)| (*key).to_owned())
        .collect();
    killed.sort_by(|a, b| utf16_cmp(a, b));
    killed
}

/// `killedDefaults`: the bundled defaults with `kills` off, once the last accepted document has
/// expired. Its kills stay in force until a newer signed document replaces it.
pub fn killed_defaults(catalog: &[(&str, KnownFlag)], kills: &[String]) -> Vec<(String, bool)> {
    catalog
        .iter()
        .map(|(key, known)| {
            let killed = kills.iter().any(|k| k == key);
            ((*key).to_owned(), known.enabled && !killed)
        })
        .collect()
}
