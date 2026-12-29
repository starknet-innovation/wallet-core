//! The flag client (`feature-flag-client.ts`, `state.ts`, `install-bucket.ts`), sans-IO:
//! `refresh` returns the one request to make, `answer` verifies the reply and keeps the last good
//! document, `snapshot` evaluates. The fallback order, on every snapshot:
//!
//! 1. a verified document within its validity window applies;
//! 2. once the last accepted document has expired (or the clock moved back before it), the
//!    bundled defaults apply except for its kills, which stay until a newer document is accepted;
//! 3. otherwise (nothing accepted, the stored copy no longer verifies, the store unreadable, the
//!    bundled keys malformed) the bundled defaults apply unchanged.
//!
//! The stored document is kept as raw text and verified when first read or replaced, so a tampered or
//! expired copy degrades to the defaults. An unreadable store applies and fetches nothing and is
//! read again next time, so a transient failure can neither lower the rollback floor nor pass for
//! a fresh install. Failed writes are ignored: memory stays authoritative.

use std::sync::{Mutex, PoisonError};

use serde_json::json;

use super::contract::MAX_ROLLOUT;
use super::evaluate::{draw_bucket, evaluate, killed_defaults, kills, Targeting};
use super::verify::{verify_document, TrustedKeys, Verification, MAX_CLOCK_SKEW_MS};
use super::{FlagPayload, FlagPolicy};
use crate::host::Storage;
use crate::js::json::{self as js_json, JsValue};
use crate::js::num::{is_safe_integer, utf16_len};
use crate::portfolio::wire::{HttpMethod, HttpOutcome, HttpRequest, HTTP_DEADLINE_MS};

const STATE_SCHEMA: f64 = 1.0;
const STATE_KEYS: [&str; 4] = ["checkedAt", "document", "schemaVersion", "sequence"];

/// Where a snapshot's values came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagSource {
    /// No current document applies (a kept kill still shows in `flags`).
    Bundled,
    /// A current document applies.
    Remote,
}

impl FlagSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bundled => "bundled",
            Self::Remote => "remote",
        }
    }
}

/// Effective flags and where they came from. Carries no identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlagSnapshot {
    /// Every catalog flag, in catalog order.
    pub flags: Vec<(String, bool)>,
    /// Overridable flags a remote kill pins off, sorted.
    pub killed: Vec<String>,
    /// The applied document's sequence, while one applies.
    pub sequence: Option<u64>,
    pub source: FlagSource,
}

/// The persisted state (`FlagState`); `sequence` 0 means nothing accepted.
#[derive(Debug, Clone, Default)]
struct State {
    checked_at: f64,
    document: Option<String>,
    sequence: u64,
}

/// What a read of the store left in memory. `accepted` is the last accepted document even once
/// stale, read only for its kills; `payload` is the same document while it verified as current.
#[derive(Debug, Clone, Default)]
struct Loaded {
    accepted: Option<FlagPayload>,
    payload: Option<FlagPayload>,
    state: State,
}

/// `createFeatureFlagClient`'s state for one wallet.
#[derive(Debug, Clone)]
pub struct FlagClient {
    policy: FlagPolicy,
    keys: TrustedKeys,
    loaded: Option<Loaded>,
    /// `None` until first read, then the bucket or its absence, for the client's life.
    bucket: Option<Option<u32>>,
    /// When the outstanding request was handed out: one at a time.
    pending: Option<f64>,
}

impl FlagClient {
    pub fn new(policy: FlagPolicy) -> Self {
        Self {
            keys: TrustedKeys::import(policy.trusted_keys),
            policy,
            loaded: None,
            bucket: None,
            pending: None,
        }
    }

    /// `refresh`'s first half: the request to make, or `None` when the store is unreadable, the
    /// last check is under `refresh_ms` old (unless `force`), or a request is outstanding. The
    /// host makes it with no cookies, no referrer and no redirects, and passes the outcome to
    /// `answer`.
    pub fn refresh(
        &mut self,
        storage: &dyn Storage,
        now_ms: f64,
        force: bool,
    ) -> Option<HttpRequest> {
        let checked_at = self.current(storage, now_ms)?.state.checked_at;
        let throttled = !force && now_ms - checked_at < self.policy.refresh_ms;
        let outstanding = self
            .pending
            .is_some_and(|since| now_ms - since < HTTP_DEADLINE_MS as f64);
        if throttled || outstanding {
            return None;
        }
        self.pending = Some(now_ms);
        Some(HttpRequest {
            method: HttpMethod::Get,
            url: self.policy.url.to_owned(),
            headers: Vec::new(),
            body: None,
            max_body_bytes: self.policy.max_document_bytes as u64,
            deadline_ms: HTTP_DEADLINE_MS,
        })
    }

    /// `refresh`'s second half: `accepted`, `unreachable` (no usable body), or the refusal's
    /// reason. A good document replaces the stored one; anything else only records the check.
    ///
    /// Answers in this process serialize the state read and write across clients.
    /// Hosts sharing files across processes must also serialize these calls.
    pub fn answer(
        &mut self,
        storage: &dyn Storage,
        outcome: &HttpOutcome,
        now_ms: f64,
    ) -> &'static str {
        // Storage replaces one file atomically, but two clients can otherwise
        // read the same old sequence before either commits its answer.
        static ANSWERS: Mutex<()> = Mutex::new(());
        let _guard = ANSWERS.lock().unwrap_or_else(PoisonError::into_inner);
        let requested_at = self.pending.take().unwrap_or(now_ms);
        let Some(stored) = self.read_state(storage, now_ms) else {
            return "unreachable";
        };
        let checked_at = requested_at.max(stored.checked_at);
        // Even a refused answer persists the check time. Carry forward the
        // latest document, keeping a higher memory floor after a failed write.
        let mut live = if self.loaded.as_ref().is_none_or(|live| {
            stored.sequence > live.state.sequence
                || (stored.sequence == live.state.sequence
                    && stored.document != live.state.document)
        }) {
            self.load(stored, now_ms)
        } else {
            self.loaded.take().unwrap_or_default()
        };
        let floor = live.state.sequence;
        let max = self.policy.max_document_bytes;
        let text = outcome
            .body
            .as_deref()
            .filter(|body| (200..300).contains(&outcome.status) && body.len() <= max)
            .map(js_json::decode_utf8);
        let verdict = text
            .as_deref()
            .map(|text| verify_document(&self.keys, self.policy.channel, max, text, floor, now_ms));
        let out = match verdict {
            Some(Verification::Ok(payload)) => {
                live.state = State {
                    checked_at,
                    document: text,
                    sequence: payload.sequence,
                };
                live.accepted = Some(payload.clone());
                live.payload = Some(payload);
                "accepted"
            }
            Some(Verification::Stale(reason, _) | Verification::Rejected(reason)) => {
                live.state.checked_at = checked_at;
                reason.as_str()
            }
            None => {
                live.state.checked_at = checked_at;
                "unreachable"
            }
        };
        let record = json!({
            // Whole milliseconds, as `Date.now()` gives them.
            "checkedAt": live.state.checked_at.max(0.0) as u64,
            "document": live.state.document,
            "schemaVersion": 1,
            "sequence": live.state.sequence,
        });
        let _ = storage.write(self.policy.state_file, record.to_string().as_bytes());
        // An invalid replacement still sets the shared floor, but cannot
        // discard a verified copy (and its kills) from this client's memory.
        if live.accepted.is_some()
            || self
                .loaded
                .as_ref()
                .is_none_or(|old| old.accepted.is_none())
        {
            self.loaded = Some(live);
        }
        out
    }

    /// `snapshot`: every catalog flag for this install, chain and version.
    pub fn snapshot(
        &mut self,
        storage: &dyn Storage,
        chain: Option<&str>,
        version: Option<&str>,
        now_ms: f64,
    ) -> FlagSnapshot {
        self.snapshot_drawing(storage, chain, version, now_ms, || {
            draw_bucket(|| crate::envelope::random::<4>().ok().map(u32::from_le_bytes))
        })
    }

    /// `snapshot` with the install bucket drawn by `draw` (the extension's `drawBucket`) when
    /// none is stored. A draw outside `[0, 9999]` is no bucket.
    pub fn snapshot_drawing(
        &mut self,
        storage: &dyn Storage,
        chain: Option<&str>,
        version: Option<&str>,
        now_ms: f64,
        draw: impl FnOnce() -> Option<u32>,
    ) -> FlagSnapshot {
        let catalog = self.policy.catalog;
        let bucket = self.install_bucket(storage, draw);
        let live = self.current(storage, now_ms).cloned().unwrap_or_default();
        // The clock can move back after verification. Recheck both bounds without
        // dropping the accepted document or its kills.
        let payload = live
            .payload
            .filter(|p| p.issued_at <= now_ms + MAX_CLOCK_SKEW_MS && now_ms < p.expires_at);
        let kills = kills(catalog, payload.as_ref().or(live.accepted.as_ref()));
        let flags = match &payload {
            None => killed_defaults(catalog, &kills),
            Some(payload) => evaluate(
                catalog,
                Some(payload),
                &Targeting {
                    bucket,
                    chain,
                    version,
                },
            ),
        };
        let mut killed: Vec<String> = catalog
            .iter()
            .filter(|(key, known)| known.local_override && kills.iter().any(|k| k == key))
            .map(|(key, _)| (*key).to_owned())
            .collect();
        killed.sort();
        FlagSnapshot {
            flags,
            killed,
            sequence: payload.as_ref().map(|p| p.sequence),
            source: if payload.is_some() {
                FlagSource::Remote
            } else {
                FlagSource::Bundled
            },
        }
    }

    // `readOrCreateFlagBucket`, once per client: the stored bucket, or a fresh draw stored (a
    // failed write still uses it). A draw out of range is no bucket and is not stored.
    fn install_bucket(
        &mut self,
        storage: &dyn Storage,
        draw: impl FnOnce() -> Option<u32>,
    ) -> Option<u32> {
        if let Some(bucket) = self.bucket {
            return bucket;
        }
        let stored = storage
            .read(self.policy.bucket_file)
            .ok()
            .flatten()
            .and_then(|bytes| js_json::parse(&js_json::decode_utf8(&bytes)))
            .and_then(|value| value.as_f64())
            .filter(|&n| is_safe_integer(n) && (0.0..10_000.0).contains(&n));
        let bucket = match stored {
            Some(n) => Some(n as u32),
            None => draw().filter(|&b| b < MAX_ROLLOUT).inspect(|b| {
                let _ = storage.write(self.policy.bucket_file, b.to_string().as_bytes());
            }),
        };
        self.bucket = Some(bucket);
        bucket
    }

    // The loaded state, read and verified once; `None` while the store cannot be read.
    fn current(&mut self, storage: &dyn Storage, now_ms: f64) -> Option<&mut Loaded> {
        if self.loaded.is_none() {
            let state = self.read_state(storage, now_ms)?;
            self.loaded = Some(self.load(state, now_ms));
        }
        self.loaded.as_mut()
    }

    fn load(&self, state: State, now_ms: f64) -> Loaded {
        let verdict = state.document.as_deref().map(|text| {
            verify_document(
                &self.keys,
                self.policy.channel,
                self.policy.max_document_bytes,
                text,
                state.sequence,
                now_ms,
            )
        });
        // A copy that no longer verifies keeps its sequence as the floor. An expired one, or
        // one the clock moved back before, keeps only its kills; a tampered one, or one whose
        // key this build dropped, keeps nothing.
        let (accepted, payload) = match verdict {
            Some(Verification::Ok(p)) => (Some(p.clone()), Some(p)),
            Some(Verification::Stale(_, p)) => (Some(p), None),
            Some(Verification::Rejected(_)) | None => (None, None),
        };
        Loaded {
            accepted,
            payload,
            state,
        }
    }

    // `readFlagState`: `None` when the store cannot be read; the empty state when the record is
    // absent or malformed. A check time after `now_ms` is clamped to it.
    fn read_state(&self, storage: &dyn Storage, now_ms: f64) -> Option<State> {
        let Some(bytes) = storage.read(self.policy.state_file).ok()? else {
            return Some(State::default());
        };
        let record = js_json::parse(&js_json::decode_utf8(&bytes));
        Some(
            record
                .and_then(|r| self.state_of(&r, now_ms))
                .unwrap_or_default(),
        )
    }

    fn state_of(&self, record: &JsValue, now_ms: f64) -> Option<State> {
        let known = record
            .as_object()?
            .iter()
            .all(|(k, _)| STATE_KEYS.contains(&k.as_str()));
        if !known || record.get("schemaVersion")?.as_f64() != Some(STATE_SCHEMA) {
            return None;
        }
        let count = |key| {
            record
                .get(key)?
                .as_f64()
                .filter(|&n| is_safe_integer(n) && n >= 0.0)
        };
        let document = match record.get("document")? {
            JsValue::Null => None,
            JsValue::String(text) if utf16_len(text) <= self.policy.max_document_bytes => {
                Some(text.clone())
            }
            _ => return None,
        };
        Some(State {
            checked_at: count("checkedAt")?.min(now_ms),
            document,
            sequence: count("sequence")? as u64,
        })
    }
}
