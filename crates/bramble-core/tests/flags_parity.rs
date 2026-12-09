//! Remote feature flags (audit A16) against what the extension's own code produced
//! (`fixtures/extension-flags.jsonl`, `bun run mobile:parity`): the canonical encoding, strict
//! base64url, the bundled-key import, `verifyFlagDocument`, the rollout bucket and its draw,
//! `evaluateFlags`, and `createFeatureFlagClient` through its fallback order, each line replayed
//! through `wallet-core`'s `flags` (and Bramble's constants for the `catalog` line).
//!
//! Departures, compared as "refused" only (the reason may differ): a lone surrogate reads as
//! U+FFFD here, so its document's canonical bytes differ and it is `bad-signature` where the
//! extension says `malformed` (`REFUSED_ONLY`). Local overrides are not ported, so a client
//! line's `overridable` and `overridden` are not compared (no case stores one).

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

use bramble_core::flags::{BUNDLED_FLAGS, FEATURE_FLAG_URL, FLAG_POLICY, TRUSTED_FLAG_KEYS};
use serde_json::{json, Value};
use starknet_wallet_core::flags::{
    canonical_json, decode_base64url, draw_bucket, evaluate, flag_bucket, killed_defaults, kills,
    parse_payload, verify_document, Channel, FlagClient, FlagPayload, FlagPolicy, KnownFlag,
    RemoteMode, Targeting, TrustedKeys, Verification,
};
use starknet_wallet_core::host::Storage;
use starknet_wallet_core::js::json;
use starknet_wallet_core::portfolio::wire::{HttpMethod, HttpOutcome};
use starknet_wallet_core::Error;

const REFUSED_ONLY: &[&str] = &["a lone surrogate in an unknown field"];

fn rows(block: &str) -> Vec<Value> {
    let rows: Vec<Value> = include_str!("fixtures/extension-flags.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|row: &Value| row["block"] == block)
        .collect();
    assert!(!rows.is_empty(), "no {block} lines");
    rows
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn leak(text: &str) -> &'static str {
    Box::leak(text.to_owned().into_boxed_str())
}

fn known(value: &Value) -> KnownFlag {
    KnownFlag {
        enabled: value["enabled"].as_bool().unwrap(),
        remote: match value.get("remote").and_then(Value::as_str) {
            Some("toggle") => RemoteMode::Toggle,
            None | Some("kill-only") => RemoteMode::KillOnly,
            Some(other) => panic!("unknown mode {other}"),
        },
        local_override: value.get("localOverride") == Some(&Value::Bool(true)),
    }
}

fn catalog(value: &Value) -> &'static [(&'static str, KnownFlag)] {
    let entries: Vec<_> = value
        .as_object()
        .unwrap()
        .iter()
        .map(|(key, flag)| (leak(key), known(flag)))
        .collect();
    Box::leak(entries.into_boxed_slice())
}

fn keys(value: &Value) -> &'static [(&'static str, &'static str)] {
    let entries: Vec<_> = value
        .as_object()
        .unwrap()
        .iter()
        .map(|(id, key)| (leak(id), leak(text(key))))
        .collect();
    Box::leak(entries.into_boxed_slice())
}

/// The extension's `FlagPayload` as `JSON.stringify` writes it.
fn payload_json(payload: &FlagPayload) -> Value {
    let flags: serde_json::Map<String, Value> = payload
        .flags
        .iter()
        .map(|(key, rule)| {
            let mut out = json!({ "enabled": rule.enabled });
            if let Some(chains) = &rule.chains {
                out["chains"] = chains.iter().map(|c| c.as_str()).collect();
            }
            if let Some(v) = &rule.max_version {
                out["maxVersion"] = json!(v);
            }
            if let Some(v) = &rule.min_version {
                out["minVersion"] = json!(v);
            }
            if let Some(r) = rule.rollout {
                out["rollout"] = json!(r);
            }
            (key.clone(), out)
        })
        .collect();
    json!({
        "channel": payload.channel.as_str(),
        "expiresAt": payload.expires_at as u64,
        "flags": flags,
        "issuedAt": payload.issued_at as u64,
        "schema": 1,
        "sequence": payload.sequence,
    })
}

fn verdict(v: &Verification) -> Value {
    match v {
        Verification::Ok(p) => json!({ "ok": true, "payload": payload_json(p) }),
        Verification::Stale(r, p) => {
            json!({ "ok": false, "payload": payload_json(p), "reason": r.as_str() })
        }
        Verification::Rejected(r) => json!({ "ok": false, "reason": r.as_str() }),
    }
}

#[test]
fn the_catalog_is_bramble_s() {
    let row = &rows("catalog")[0];
    let bundled: Vec<_> = catalog(&row["bundled"]).to_vec();
    assert_eq!(bundled, BUNDLED_FLAGS);
    assert_eq!(keys(&row["trustedKeys"]), TRUSTED_FLAG_KEYS);
    assert_eq!(text(&row["url"]), FEATURE_FLAG_URL);
    assert_eq!(FLAG_POLICY.url, FEATURE_FLAG_URL);
    assert_eq!(text(&row["channel"]), FLAG_POLICY.channel.as_str());
    assert_eq!(row["refreshMs"].as_f64(), Some(FLAG_POLICY.refresh_ms));
    assert_eq!(
        row["maxDocumentBytes"].as_u64(),
        Some(FLAG_POLICY.max_document_bytes as u64)
    );
    assert_eq!(FLAG_POLICY.catalog, BUNDLED_FLAGS);
    assert_eq!(FLAG_POLICY.trusted_keys, TRUSTED_FLAG_KEYS);
    // Every bundled key imports, so the set is not silently dropped.
    assert_eq!(TrustedKeys::import(TRUSTED_FLAG_KEYS).ids().count(), 1);
}

#[test]
fn canonical_json_and_base64url_are_the_extensions() {
    for row in rows("canonical") {
        let input = text(&row["input"]);
        let ours = canonical_json(&json::parse(input).unwrap());
        assert_eq!(ours.as_deref(), row["out"].as_str(), "{input}");
    }
    for row in rows("base64url") {
        let input = text(&row["input"]);
        let ours = decode_base64url(input)
            .map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
        assert_eq!(ours.as_deref(), row["out"].as_str(), "{input}");
    }
}

#[test]
fn a_malformed_bundled_key_drops_the_set() {
    for row in rows("keys") {
        let mut ids: Vec<String> = TrustedKeys::import(keys(&row["keys"]))
            .ids()
            .map(str::to_owned)
            .collect();
        ids.sort();
        assert_eq!(json!(ids), row["imported"], "{}", row["keys"]);
    }
}

#[test]
fn every_document_gets_the_extensions_verdict() {
    let rows = rows("verify");
    assert_eq!(text(&rows[0]["channel"]), "production");
    for row in &rows {
        let name = text(&row["name"]);
        let ours = verify_document(
            &TrustedKeys::import(keys(&row["keys"])),
            Channel::Production,
            FLAG_POLICY.max_document_bytes,
            text(&row["text"]),
            row["minSequence"].as_u64().unwrap(),
            row["now"].as_f64().unwrap(),
        );
        if REFUSED_ONLY.contains(&name) {
            assert_eq!(row["out"]["ok"], false, "{name}");
            assert!(!matches!(ours, Verification::Ok(_)), "{name}");
            continue;
        }
        assert_eq!(verdict(&ours), row["out"], "{name}");
    }
}

#[test]
fn buckets_and_draws_match() {
    for row in rows("bucket") {
        let bucket = u32::try_from(row["bucket"].as_u64().unwrap()).unwrap();
        let ours = flag_bucket(text(&row["key"]), bucket);
        assert_eq!(json!(ours), row["out"], "{row}");
    }
    for row in rows("draw") {
        let mut words = row["words"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| u32::try_from(w.as_u64().unwrap()).unwrap());
        assert_eq!(json!(draw_bucket(|| words.next())), row["out"], "{row}");
    }
}

fn values(flags: &[(String, bool)]) -> Value {
    json!(flags.iter().cloned().collect::<BTreeMap<_, _>>())
}

#[test]
fn evaluation_matches_for_every_rule_and_targeting() {
    for row in rows("evaluate") {
        let catalog = catalog(&row["catalog"]);
        let payload = match &row["payload"] {
            Value::Null => None,
            wire => Some(parse_payload(&json::parse(&wire.to_string()).unwrap()).unwrap()),
        };
        let t = &row["targeting"];
        let targeting = Targeting {
            bucket: t["bucket"].as_u64().map(|b| u32::try_from(b).unwrap()),
            chain: t["chain"].as_str(),
            version: t["version"].as_str(),
        };
        let killed = kills(catalog, payload.as_ref());
        assert_eq!(
            values(&evaluate(catalog, payload.as_ref(), &targeting)),
            row["values"],
            "{row}"
        );
        assert_eq!(json!(killed), row["kills"], "{row}");
        assert_eq!(
            values(&killed_defaults(catalog, &killed)),
            row["killedDefaults"],
            "{row}"
        );
    }
}

/// The client's store: reads of a file fail while its count lasts; writes fail when told to.
#[derive(Default)]
struct Scripted {
    files: RefCell<HashMap<String, Vec<u8>>>,
    failing_reads: RefCell<HashMap<String, u64>>,
    failing_writes: bool,
}

impl Storage for Scripted {
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        if let Some(left) = self
            .failing_reads
            .borrow_mut()
            .get_mut(key)
            .filter(|n| **n > 0)
        {
            *left -= 1;
            return Err(Error::storage("unreadable"));
        }
        Ok(self.files.borrow().get(key).cloned())
    }
    fn write(&self, key: &str, value: &[u8]) -> Result<(), Error> {
        if self.failing_writes {
            return Err(Error::storage("unwritable"));
        }
        self.files.borrow_mut().insert(key.into(), value.to_vec());
        Ok(())
    }
    fn rename(&self, _: &str, _: &str) -> Result<(), Error> {
        Err(Error::storage("unused"))
    }
}

const STATE: &str = "feature-flags.json";
const BUCKET: &str = "feature-flag-bucket.json";

fn stored(storage: &Scripted, file: &str) -> Value {
    storage
        .files
        .borrow()
        .get(file)
        .map_or(Value::Null, |bytes| serde_json::from_slice(bytes).unwrap())
}

fn outcome(answer: &Value) -> HttpOutcome {
    let failed = HttpOutcome {
        status: 0,
        retry_after: None,
        body: None,
        timed_out: false,
    };
    if answer == "fail" {
        return failed;
    }
    let body = match (answer.get("body"), answer.get("bodyHex")) {
        (Some(body), _) => text(body).as_bytes().to_vec(),
        (None, Some(hex)) => (0..text(hex).len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text(hex)[i..i + 2], 16).unwrap())
            .collect(),
        (None, None) => panic!("an answer without a body"),
    };
    HttpOutcome {
        status: u16::try_from(answer["status"].as_u64().unwrap()).unwrap(),
        body: Some(body),
        ..failed
    }
}

#[test]
fn the_client_follows_the_extensions_fallback_order() {
    for row in rows("client") {
        let name = text(&row["name"]);
        let policy = FlagPolicy {
            catalog: catalog(&row["catalog"]),
            trusted_keys: keys(&row["keys"]),
            url: leak(text(&row["url"])),
            state_file: STATE,
            bucket_file: BUCKET,
            ..FLAG_POLICY
        };
        let storage = Scripted {
            failing_writes: row["failWrites"].as_bool().unwrap(),
            ..Scripted::default()
        };
        for (file, key) in [(STATE, "state"), (BUCKET, "bucket")] {
            let count = row["failGets"][key].as_u64().unwrap();
            storage
                .failing_reads
                .borrow_mut()
                .insert(file.into(), count);
            if !row["stored"][key].is_null() {
                let body = row["stored"][key].to_string().into_bytes();
                storage.files.borrow_mut().insert(file.into(), body);
            }
        }
        let version = row["version"].as_str();
        let draw = u32::try_from(row["draw"].as_u64().unwrap()).unwrap();
        let mut client = FlagClient::new(policy);
        for (i, step) in row["steps"].as_array().unwrap().iter().enumerate() {
            let at = step["at"].as_f64().unwrap();
            let here = format!("{name}, step {i}");
            if step["op"] == "snapshot" {
                let ours =
                    client.snapshot_drawing(&storage, step["chain"].as_str(), version, at, || {
                        Some(draw)
                    });
                let out = &step["out"];
                assert_eq!(values(&ours.flags), out["flags"], "{here}");
                assert_eq!(json!(ours.killed), out["killed"], "{here}");
                assert_eq!(json!(ours.sequence), out["sequence"], "{here}");
                assert_eq!(ours.source.as_str(), out["source"], "{here}");
                continue;
            }
            let request = client.refresh(&storage, at, step["force"].as_bool().unwrap());
            let Some(request) = request else {
                assert!(step["request"].is_null(), "{here}: the extension fetched");
                assert!(
                    ["skipped", "unreachable"].contains(&text(&step["out"])),
                    "{here}"
                );
                continue;
            };
            let sent = &step["request"];
            assert_eq!(request.url, text(&sent["url"]), "{here}");
            assert_eq!(request.method, HttpMethod::Get, "{here}");
            assert_eq!(text(&sent["init"]["method"]), "GET", "{here}");
            assert!(
                request.headers.is_empty() && request.body.is_none(),
                "{here}"
            );
            assert_eq!(request.max_body_bytes, 16 * 1024, "{here}");
            let ours = client.answer(&storage, &outcome(&step["answer"]), at);
            assert_eq!(ours, text(&step["out"]), "{here}");
        }
        assert_eq!(stored(&storage, STATE), row["after"]["state"], "{name}");
        assert_eq!(stored(&storage, BUCKET), row["after"]["bucket"], "{name}");
    }
}
