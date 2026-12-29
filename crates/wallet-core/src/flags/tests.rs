//! Unit tests over documents signed here; `bramble-core`'s `flags_parity.rs` replays the
//! extension's own outcomes (`extension-flags.jsonl`).

use std::cell::Cell;

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};

use super::*;
use crate::host::testing::Memory;
use crate::host::Storage;
use crate::js::json;
use crate::portfolio::wire::{HttpMethod, HttpOutcome};
use crate::Error;

const DAY: f64 = 86_400_000.0;
/// 2026-11-16T12:00:00Z.
const NOW: f64 = 1_794_830_400_000.0;
const SEED: [u8; 32] = [7; 32];

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn public_key() -> &'static str {
    let key = SigningKey::from_bytes(&SEED).verifying_key();
    Box::leak(b64(key.as_bytes()).into_boxed_str())
}

const fn flag(enabled: bool, remote: RemoteMode, local_override: bool) -> KnownFlag {
    KnownFlag {
        enabled,
        remote,
        local_override,
    }
}

const CATALOG: &[(&str, KnownFlag)] = &[
    ("test.kill", flag(true, RemoteMode::KillOnly, false)),
    ("test.local", flag(true, RemoteMode::KillOnly, true)),
    ("test.toggle", flag(false, RemoteMode::Toggle, false)),
];

fn policy() -> FlagPolicy {
    FlagPolicy {
        catalog: CATALOG,
        channel: Channel::Production,
        url: "https://flags.example/v1/production.json",
        trusted_keys: Box::leak(Box::new([("flags-test", public_key())])),
        refresh_ms: 30.0 * 60_000.0,
        max_document_bytes: 16 * 1024,
        state_file: "flags.json",
        bucket_file: "flag-bucket.json",
    }
}

fn stamp(ms: f64) -> String {
    let date = crate::history::time::format_utc_date_time(ms as u64);
    format!("{}Z", date.replacen(' ', "T", 1))
}

/// A signed document; `flags` and `sequence` as given, valid around `NOW`.
fn document(flags: &str, sequence: u64) -> String {
    let payload = format!(
        r#"{{"channel":"production","expiresAt":"{}","flags":{flags},"issuedAt":"{}","schema":1,"sequence":{sequence}}}"#,
        stamp(NOW + 30.0 * DAY),
        stamp(NOW - DAY),
    );
    sign(&payload)
}

fn sign(payload: &str) -> String {
    let canonical = canonical_json(&json::parse(payload).unwrap()).unwrap();
    let signature = SigningKey::from_bytes(&SEED).sign(canonical.as_bytes());
    format!(
        r#"{{"keyId":"flags-test","payload":{payload},"signature":"{}"}}"#,
        b64(&signature.to_bytes())
    )
}

fn verify(text: &str, min_sequence: u64, now: f64) -> Verification {
    let keys = TrustedKeys::import(policy().trusted_keys);
    verify_document(
        &keys,
        Channel::Production,
        16 * 1024,
        text,
        min_sequence,
        now,
    )
}

fn reason(v: &Verification) -> &'static str {
    match v {
        Verification::Ok(_) => "ok",
        Verification::Stale(r, _) | Verification::Rejected(r) => r.as_str(),
    }
}

#[test]
fn rfc_8032_vectors_verify_strictly() {
    let vectors = [
        ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "", "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
        ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72", "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
        ("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82", "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    ];
    for (public, message, signature) in vectors {
        let key = VerifyingKey::from_bytes(&hex(public).try_into().unwrap()).unwrap();
        let mut proof: [u8; 64] = hex(signature).try_into().unwrap();
        let signature = ed25519_dalek::Signature::from_bytes(&proof);
        assert!(key.verify_strict(&hex(message), &signature).is_ok());
        proof[0] ^= 1;
        let tampered = ed25519_dalek::Signature::from_bytes(&proof);
        assert!(key.verify_strict(&hex(message), &tampered).is_err());
    }
}

#[test]
fn canonical_json_is_the_signed_encoding() {
    let canonical = |text: &str| canonical_json(&json::parse(text).unwrap());
    assert_eq!(
        canonical(r#"{"b":[1.0,-0,1e2],"a":{"z":"\u001f/","y":null}}"#).as_deref(),
        Some(r#"{"a":{"y":null,"z":"\u001f/"},"b":[1,0,100]}"#)
    );
    // UTF-16 order puts a surrogate pair (U+1F600) before U+FF61.
    assert_eq!(
        canonical("{\"\u{ff61}\":1,\"\u{1f600}\":2}").as_deref(),
        Some("{\"\u{1f600}\":2,\"\u{ff61}\":1}")
    );
    for refused in ["[1.5]", "[9007199254740992]", "[1e400]"] {
        assert_eq!(canonical(refused), None, "{refused}");
    }
    let nested = |depth: usize| format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
    assert!(canonical(&nested(16)).is_some());
    assert_eq!(canonical(&nested(17)), None);
}

#[test]
fn base64url_is_strict() {
    assert_eq!(decode_base64url(""), Some(Vec::new()));
    assert_eq!(decode_base64url("-_8"), Some(vec![0xfb, 0xff]));
    for refused in ["A", "AB", "AA==", "+/8", "a b"] {
        assert_eq!(decode_base64url(refused), None, "{refused}");
    }
}

#[test]
fn one_malformed_bundled_key_drops_them_all() {
    let key = public_key();
    let ids = |keys: &[(&str, &str)]| {
        TrustedKeys::import(keys)
            .ids()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&[("flags-test", key)]), ["flags-test"]);
    assert!(ids(&[("flags-test", key), ("Upper", key)]).is_empty());
    assert!(ids(&[("flags-test", key), ("short", &key[..42])]).is_empty());
}

#[test]
fn verification_follows_the_extensions_order() {
    let good = document(r#"{"test.kill":{"enabled":false}}"#, 5);
    let check = |text: &str, min, now| reason(&verify(text, min, now));
    assert_eq!(check(&good, 5, NOW), "ok");
    assert_eq!(check(&good, 6, NOW), "rollback");
    assert_eq!(check(&good, 6, NOW + 60.0 * DAY), "rollback");
    assert_eq!(check(&good, 0, NOW + 30.0 * DAY), "expired");
    assert_eq!(check(&good, 0, NOW - DAY - 300_000.0), "ok");
    assert_eq!(check(&good, 0, NOW - DAY - 300_001.0), "not-yet-valid");
    let tampered = good.replace("\"sequence\":5", "\"sequence\":6");
    assert_eq!(check(&tampered, 0, NOW), "bad-signature");
    assert_eq!(
        check(&good.replace("flags-test", "flags-other"), 0, NOW),
        "unknown-key"
    );
    assert_eq!(
        check(&good.replace("flags-test", "Flags"), 0, NOW),
        "malformed"
    );
    assert_eq!(check(&format!("{good:16385}"), 0, NOW), "too-large");
    let beta = sign(&format!(
        r#"{{"channel":"beta","expiresAt":"{}","flags":{{}},"issuedAt":"{}","schema":1,"sequence":1}}"#,
        stamp(NOW + DAY),
        stamp(NOW - DAY)
    ));
    assert_eq!(check(&beta, 0, NOW), "wrong-channel");
    assert_eq!(check(&sign(r#"{"schema":2}"#), 0, NOW), "wrong-schema");
    assert_eq!(check(&sign(r#"{"schema":1}"#), 0, NOW), "malformed");
    assert_eq!(check(&sign("null"), 0, NOW), "malformed");
}

#[test]
fn evaluation_lowers_kill_only_flags_and_decides_toggles() {
    let payload = |flags: &str| match verify(&document(flags, 1), 0, NOW) {
        Verification::Ok(payload) => payload,
        other => panic!("{other:?}"),
    };
    let on = |bucket, flags: &str| {
        let p = payload(flags);
        let targeting = Targeting {
            bucket,
            chain: Some("SN_MAIN"),
            version: Some("1.2.0"),
        };
        evaluate(CATALOG, Some(&p), &targeting)
            .into_iter()
            .map(|(_, v)| v)
            .collect::<Vec<_>>()
    };
    let all =
        |rule: &str| format!(r#"{{"test.kill":{rule},"test.local":{rule},"test.toggle":{rule}}}"#);
    assert_eq!(on(Some(0), &all(r#"{"enabled":false}"#)), [false; 3]);
    assert_eq!(on(Some(0), &all(r#"{"enabled":true}"#)), [true; 3]);
    let sepolia = all(r#"{"enabled":true,"chains":["SN_SEPOLIA"]}"#);
    assert_eq!(on(Some(0), &sepolia), [false; 3]);
    let newer = all(r#"{"enabled":true,"minVersion":"1.10.0"}"#);
    assert_eq!(on(Some(0), &newer), [false; 3]);
    // Without a bucket a rollout keeps the default; a kill does not need one.
    let rollout = all(r#"{"enabled":true,"rollout":10000}"#);
    assert_eq!(on(None, &rollout), [true, true, false]);
    let kill = all(r#"{"enabled":false,"rollout":10000}"#);
    assert_eq!(on(None, &kill), [false; 3]);
    assert_eq!(flag_bucket("swap.enabled", 0), 2321);
    assert_eq!(flag_bucket("swap.enabled", 4999), 7320);
    let p = payload(&all(r#"{"enabled":false}"#));
    assert_eq!(
        kills(CATALOG, Some(&p)),
        ["test.kill", "test.local", "test.toggle"]
    );
}

#[test]
fn the_bucket_draw_rejects_the_biased_tail() {
    let draw = |words: &[u32]| {
        let mut words = words.iter().copied();
        draw_bucket(|| words.next())
    };
    assert_eq!(draw(&[4_294_959_999]), Some(9999));
    assert_eq!(draw(&[4_294_960_000, 7]), Some(7));
    assert_eq!(draw(&[4_294_967_295]), None);
}

fn answered(body: Option<String>) -> HttpOutcome {
    HttpOutcome {
        status: if body.is_some() { 200 } else { 0 },
        retry_after: None,
        timed_out: body.is_none(),
        body: body.map(String::into_bytes),
    }
}

#[test]
fn the_client_fetches_verifies_and_falls_back() {
    let storage = Memory::default();
    let mut client = FlagClient::new(policy());
    let request = client.refresh(&storage, NOW, false).unwrap();
    assert_eq!(request.method, HttpMethod::Get);
    assert_eq!(request.url, policy().url);
    assert!(request.headers.is_empty() && request.body.is_none());
    assert_eq!(request.max_body_bytes, 16 * 1024);
    // One request at a time.
    assert!(client.refresh(&storage, NOW, true).is_none());
    let kills = r#"{"test.kill":{"enabled":false},"test.local":{"enabled":false}}"#;
    let ok = answered(Some(document(kills, 5)));
    assert_eq!(client.answer(&storage, &ok, NOW), "accepted");
    let snapshot = client.snapshot_drawing(&storage, None, None, NOW, || Some(42));
    assert_eq!(snapshot.source, FlagSource::Remote);
    assert_eq!(snapshot.sequence, Some(5));
    assert_eq!(snapshot.killed, ["test.local"]);
    let bucket = storage.read("flag-bucket.json").unwrap();
    assert_eq!(bucket.as_deref(), Some(&b"42"[..]));
    // Throttled, then a failed fetch keeps the document.
    assert!(client.refresh(&storage, NOW + 60_000.0, false).is_none());
    let later = NOW + 30.0 * 60_000.0;
    assert!(client.refresh(&storage, later, false).is_some());
    assert_eq!(
        client.answer(&storage, &answered(None), later),
        "unreachable"
    );
    // A new client reads the stored copy; once expired only its kills remain.
    let mut reread = FlagClient::new(policy());
    let expired = reread.snapshot_drawing(&storage, None, None, NOW + 30.0 * DAY, || None);
    assert_eq!(expired.source, FlagSource::Bundled);
    let values: Vec<bool> = expired.flags.iter().map(|(_, v)| *v).collect();
    assert_eq!(values, [false, false, false]);
}

/// Storage whose reads fail a set number of times.
struct Flaky {
    memory: Memory,
    failures: Cell<u32>,
}

impl Storage for Flaky {
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        if self.failures.get() > 0 {
            self.failures.set(self.failures.get() - 1);
            return Err(Error::storage("unreadable"));
        }
        self.memory.read(key)
    }
    fn write(&self, key: &str, value: &[u8]) -> Result<(), Error> {
        self.memory.write(key, value)
    }
    fn rename(&self, from: &str, to: &str) -> Result<(), Error> {
        self.memory.rename(from, to)
    }
}

#[test]
fn an_unreadable_store_fetches_nothing_and_is_read_again() {
    let storage = Flaky {
        memory: Memory::default(),
        failures: Cell::new(1),
    };
    let mut client = FlagClient::new(policy());
    assert!(client.refresh(&storage, NOW, true).is_none());
    assert!(client.refresh(&storage, NOW, true).is_some());
}

#[test]
fn cached_snapshots_recheck_the_issue_time_and_keep_kills_on_clock_rollback() {
    let storage = Memory::default();
    let mut client = FlagClient::new(policy());
    let flags = r#"{"test.local":{"enabled":false},"test.toggle":{"enabled":true}}"#;
    let reply = answered(Some(document(flags, 6)));
    assert_eq!(client.answer(&storage, &reply, NOW), "accepted");

    let boundary = NOW - DAY - 300_000.0;
    let snapshot =
        |c: &mut FlagClient, time| c.snapshot_drawing(&storage, None, None, time, || Some(42));
    let current = snapshot(&mut client, boundary);
    assert_eq!(current.source, FlagSource::Remote);
    assert_eq!(current.sequence, Some(6));
    assert!(current.flags.contains(&("test.toggle".into(), true)));

    // A cached document and a fresh read must agree just outside the tolerated skew.
    let early = boundary - 1.0;
    let stale = snapshot(&mut client, early);
    assert_eq!(stale, snapshot(&mut FlagClient::new(policy()), early));
    assert_eq!(stale.source, FlagSource::Bundled);
    assert_eq!(stale.sequence, None);
    assert_eq!(stale.killed, ["test.local"]);
    assert_eq!(
        stale.flags.iter().map(|(_, v)| *v).collect::<Vec<_>>(),
        [true, false, false]
    );
    assert_eq!(snapshot(&mut client, boundary), current);
}

#[test]
fn a_reloaded_document_stays_subject_to_both_time_bounds() {
    let storage = Memory::default();
    let reply = answered(Some(document("{}", 5)));
    assert_eq!(
        FlagClient::new(policy()).answer(&storage, &reply, NOW),
        "accepted"
    );
    let mut client = FlagClient::new(policy());
    let mut source = |time| {
        client
            .snapshot_drawing(&storage, None, None, time, || None)
            .source
    };
    assert_eq!(source(NOW), FlagSource::Remote);
    assert_eq!(source(NOW - DAY - 300_001.0), FlagSource::Bundled);
    assert_eq!(source(NOW + 30.0 * DAY - 1.0), FlagSource::Remote);
    assert_eq!(source(NOW + 30.0 * DAY), FlagSource::Bundled);
}

fn shared_snapshot(client: &mut FlagClient, storage: &Memory) -> FlagSnapshot {
    client.snapshot_drawing(storage, None, None, NOW + 10.0, || Some(42))
}

#[test]
fn delayed_or_failed_answers_preserve_another_clients_newer_document() {
    let newer = answered(Some(document(r#"{"test.toggle":{"enabled":true}}"#, 6)));
    let older = answered(Some(document(r#"{"test.toggle":{"enabled":false}}"#, 5)));
    for (outcome, expected) in [(older, "rollback"), (answered(None), "unreachable")] {
        let storage = Memory::default();
        let mut first = FlagClient::new(policy());
        let mut delayed = FlagClient::new(policy());
        assert!(delayed.refresh(&storage, NOW, true).is_some());
        assert!(first.refresh(&storage, NOW + 1.0, true).is_some());
        assert_eq!(first.answer(&storage, &newer, NOW + 2.0), "accepted");
        let current = shared_snapshot(&mut first, &storage);
        assert_eq!(current.sequence, Some(6));
        assert_eq!(delayed.answer(&storage, &outcome, NOW + 3.0), expected);
        assert_eq!(shared_snapshot(&mut delayed, &storage), current);
        assert_eq!(
            shared_snapshot(&mut FlagClient::new(policy()), &storage),
            current
        );
        // Keep the newer request's check time too.
        assert!(FlagClient::new(policy())
            .refresh(&storage, NOW + policy().refresh_ms, false)
            .is_none());
    }
}

#[test]
fn a_cached_client_does_not_write_when_the_shared_floor_cannot_be_read() {
    let storage = Flaky {
        memory: Memory::default(),
        failures: Cell::new(0),
    };
    let mut client = FlagClient::new(policy());
    assert!(client.refresh(&storage, NOW, true).is_some());
    let newer = answered(Some(document("{}", 6)));
    let older = answered(Some(document("{}", 5)));
    assert_eq!(
        FlagClient::new(policy()).answer(&storage, &newer, NOW),
        "accepted"
    );
    storage.failures.set(1);
    assert_eq!(client.answer(&storage, &older, NOW), "unreachable");
    assert_eq!(
        shared_snapshot(&mut FlagClient::new(policy()), &storage.memory).sequence,
        Some(6)
    );
    assert_eq!(client.answer(&storage, &older, NOW), "rollback");
    assert_eq!(client.answer(&storage, &newer, NOW), "accepted");
}

#[test]
fn a_lower_stored_floor_cannot_replace_the_clients_higher_floor() {
    let storage = Memory::default();
    let mut client = FlagClient::new(policy());
    let newer = answered(Some(document("{}", 6)));
    let older = answered(Some(document("{}", 5)));
    assert_eq!(client.answer(&storage, &newer, NOW), "accepted");
    storage.0.borrow_mut().clear();
    assert_eq!(client.answer(&storage, &older, NOW), "rollback");
    assert_eq!(
        shared_snapshot(&mut FlagClient::new(policy()), &storage).sequence,
        Some(6)
    );
}

#[test]
fn an_invalid_replacement_does_not_evict_verified_kills_or_allow_a_lower_answer() {
    let storage = Memory::default();
    let mut client = FlagClient::new(policy());
    let kills = answered(Some(document(r#"{"test.local":{"enabled":false}}"#, 5)));
    assert_eq!(client.answer(&storage, &kills, NOW), "accepted");
    storage
        .write(
            policy().state_file,
            br#"{"checkedAt":0,"document":null,"schemaVersion":1,"sequence":6}"#,
        )
        .unwrap();
    assert_eq!(client.answer(&storage, &kills, NOW), "rollback");
    assert_eq!(
        shared_snapshot(&mut client, &storage).killed,
        ["test.local"]
    );
    assert_eq!(
        FlagClient::new(policy()).answer(&storage, &kills, NOW),
        "rollback"
    );
    let newer = answered(Some(document("{}", 7)));
    assert_eq!(client.answer(&storage, &newer, NOW), "accepted");
    assert_eq!(shared_snapshot(&mut client, &storage).sequence, Some(7));
}
