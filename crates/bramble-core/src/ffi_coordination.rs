//! UniFFI surface for Nostr coordination (Bramble's `mobile/docs/nostr-multisig.md` §3.4): relay
//! selection, and one "Check for updates" as a sans-IO plan the host drives with its WebSockets
//! and RPC. Gift-wrap plaintext and raw events stay in the core; only counts and intent ids come
//! back.
//!
//! Sharing a stored intent (`share_multisig_intent`, the extension's
//! `wallet.shareArgentMultisigIntent`) is the other direction: the core picks the recipients and
//! wraps the package, the host sends the frames of a `NostrPublishPlan`, and the core counts the
//! acknowledgements. The STRK20 key, CallSet and relay shares publish through the same plan.
//!
//! A sync imports every trusted package it opens, as the extension's `syncIntents` does
//! (`importSharedIntent` in `multisig-coordination-ops.ts`): each import is checked against a
//! fresh `MultisigStateRead` of the multisig, which the plan hands the host one at a time.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard};

use wallet_core::nostr::relay::PublishMany;

use crate::account_store::VaultPayload;
use crate::privacy::multisig_key::SharedKeyMark;
use wallet_core::nostr::sync_window::nostr_sync_since;

use crate::account_names::utf16_len;
use crate::coordination::{self, SHARE_UNAVAILABLE};
use crate::ffi_coordination_sync::Importing;
use crate::multisig_rpc::MultisigStateRead;
use crate::multisig_tx_ops::refused;
use crate::multisig_tx_remove::MAX_INTENT_ID_LENGTH;
use crate::nostr_relay::{self, RelayStep, SyncJudge};
use crate::{
    contacts, multisig_constants, multisig_intents, multisig_store, CoreError, WalletCore,
};

/// Relay selection and the timeouts the host enforces (`RELAY_TIMEOUT_MS` for connect and sync).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RelayPolicy {
    pub relay_urls: Vec<String>,
    pub connect_timeout_ms: u32,
    pub request_timeout_ms: u32,
    pub is_custom: bool,
}

/// What one "Check for updates" did, as the extension's sync answers. `received` counts the wraps
/// this sync is finished with (imported, nothing new, or refused for good); a wrap refused for a
/// passing reason is opened again by the next sync. `intent_ids` are the intents it imported or
/// added signatures to, once each, and `imported` their number.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CoordinationSyncOutcome {
    pub received: u32,
    pub imported: u32,
    pub intent_ids: Vec<String>,
}

/// What the host does next for a sync whose relays are done.
#[derive(uniffi::Enum)]
pub enum CoordinationSyncStep {
    /// Drive `read`, a fresh read of the multisig, to its end (a failed request included), then
    /// hand it back through `coordination_sync_import`.
    Read { read: Arc<MultisigStateRead> },
    /// Terminal: the sync is over. Its checkpoint is written best effort, as the extension's: if
    /// the write fails, the next sync reads the same wraps again.
    Done { outcome: CoordinationSyncOutcome },
}

/// One coordination sync: the host opens a socket per relay, sends `open_frame`, forwards every
/// frame to `accept_frame` and does what its `RelayStep` says (a `NextPage` is read on the same
/// socket), and reports timeouts, errors and closes through `relay_ended`. Then
/// `coordination_sync_open` opens what the relays returned and steps through the imports.
#[derive(uniffi::Object)]
pub struct NostrSyncPlan {
    pub(crate) judge: SyncJudge,
    pub(crate) record_id: String,
    pub(crate) now: u64,
    pub(crate) seen: HashSet<String>,
    stage: Mutex<Stage>,
}

pub(crate) enum Stage {
    Relays,
    Importing(Box<Importing>),
    Over,
}

impl NostrSyncPlan {
    // A poisoned lock means a panic mid-step: the sync is over.
    pub(crate) fn stage(&self) -> MutexGuard<'_, Stage> {
        self.stage.lock().unwrap_or_else(|poisoned| {
            let mut guard = poisoned.into_inner();
            *guard = Stage::Over;
            guard
        })
    }
}

#[uniffi::export]
impl NostrSyncPlan {
    /// The relays to open, in order.
    pub fn relay_urls(&self) -> Vec<String> {
        self.judge.relay_urls()
    }

    /// The subscription frame to send once relay `relay` is connected.
    pub fn open_frame(&self, relay: u32) -> String {
        let _ = relay;
        self.judge.open_frame()
    }

    /// Judges one text frame from relay `relay`.
    pub fn accept_frame(&self, relay: u32, frame: String) -> RelayStep {
        self.judge.accept_frame(relay as usize, &frame)
    }

    /// Relay `relay` timed out, errored, or closed.
    pub fn relay_ended(&self, relay: u32) {
        self.judge.relay_ended(relay as usize);
    }
}

/// What one share did, as the extension's `shareArgentMultisigIntent` answers: `recipients` is
/// how many wraps at least one relay accepted, `relays` the acknowledgements in all, and
/// `total_recipients` how many co-signers were wrapped for.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NostrShareOutcome {
    pub recipients: u32,
    pub relays: u32,
    pub total_recipients: u32,
}

/// One publish of the gift wraps the core built. The host opens a socket per `relay_urls` entry,
/// sends every `event_frames` frame, forwards each text frame it receives to `accept_frame`, and
/// closes a relay on `Finish` or at `RelayPolicy.request_timeout_ms`. Once `durable`, every wrap
/// has a relay copy and the host may close the rest, as the extension does. Then `outcome`. The
/// frames are public ciphertext; the host never counts acknowledgements itself.
#[derive(uniffi::Object)]
pub struct NostrPublishPlan {
    publish: Mutex<PublishMany>,
    /// A STRK20 key share's mark, recorded once a relay accepted a wrap.
    key_shared: Option<SharedKeyMark>,
}

impl NostrPublishPlan {
    /// Wraps `content` for `recipients` (`coordination::cosigner_recipients`) and starts its
    /// publish to `relay_urls`. Every wrap is built or none is; a failure is `SHARE_UNAVAILABLE`.
    pub(crate) fn wrap(
        vault: &VaultPayload,
        recipients: &[String],
        identifier: &str,
        content: &str,
        now: u64,
        relay_urls: &[String],
        key_shared: Option<SharedKeyMark>,
    ) -> Result<Arc<Self>, CoreError> {
        let wraps = coordination::cosigner_wraps(vault, recipients, identifier, content, now)
            .map_err(|_| unavailable())?;
        let publish = nostr_relay::publish_many(&wraps, relay_urls).map_err(|_| unavailable())?;
        Ok(Arc::new(Self {
            publish: Mutex::new(publish),
            key_shared,
        }))
    }

    fn publish(&self) -> MutexGuard<'_, PublishMany> {
        self.publish
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[uniffi::export]
impl NostrPublishPlan {
    /// The relays to open, in order; `relay` below indexes this list.
    pub fn relay_urls(&self) -> Vec<String> {
        self.publish().relay_urls().to_vec()
    }

    /// The EVENT frames to send to every relay.
    pub fn event_frames(&self) -> Vec<String> {
        self.publish().event_frames()
    }

    /// Judges one text frame from relay `relay`.
    pub fn accept_frame(&self, relay: u32, frame: String) -> RelayStep {
        self.publish().accept_frame(relay as usize, &frame).into()
    }

    /// Every wrap has been accepted by at least one relay (`returnWhenDurable`).
    pub fn durable(&self) -> bool {
        self.publish().durable()
    }

    /// The counts once the relays are done; "Secure co-signer sharing is unavailable. Try again
    /// shortly" when no relay accepted anything. A key share's outcome also records that a
    /// co-owner holds the key, as the extension's `markKeyShared` does once `recipients > 0`.
    pub fn outcome(&self) -> Result<NostrShareOutcome, CoreError> {
        let counts = self
            .publish()
            .acknowledgements()
            .map_err(|_| unavailable())?;
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        // `acknowledgements` refuses a publish no relay accepted, so a wrap reached a co-owner.
        if let Some(mark) = &self.key_shared {
            mark.record()?;
        }
        Ok(NostrShareOutcome {
            recipients: count(counts.iter().filter(|acks| **acks > 0).count()),
            relays: counts
                .iter()
                .fold(0u32, |sum, acks| sum.saturating_add(*acks)),
            total_recipients: count(counts.len()),
        })
    }
}

#[cfg(test)]
impl NostrPublishPlan {
    /// The gift wraps it sends, as event JSON.
    pub(crate) fn events(&self) -> Vec<String> {
        self.event_frames()
            .iter()
            .map(|frame| {
                let frame: serde_json::Value = serde_json::from_str(frame).unwrap();
                frame[1].to_string()
            })
            .collect()
    }

    /// The first relay answers every wrap with `accepted`.
    pub(crate) fn answer_all(&self, accepted: bool) {
        for event in self.events() {
            let event: serde_json::Value = serde_json::from_str(&event).unwrap();
            let ok = serde_json::json!(["OK", event["id"], accepted, ""]);
            self.accept_frame(0, ok.to_string());
        }
    }

    pub(crate) fn accept_all(&self) {
        self.answer_all(true);
    }
}

fn unavailable() -> CoreError {
    CoreError::Coordination {
        reason: SHARE_UNAVAILABLE.into(),
    }
}

pub(crate) fn not_found() -> CoreError {
    CoreError::InvalidInput {
        reason: "shared account not found".into(),
    }
}

#[uniffi::export]
impl WalletCore {
    /// The relays coordination uses and the timeouts the host enforces.
    pub fn relay_policy(&self) -> Result<RelayPolicy, CoreError> {
        self.require_unlocked()?;
        let file = coordination::load(self.data_dir())?;
        let timeout = multisig_constants::get().relays.timeout_ms;
        Ok(RelayPolicy {
            relay_urls: coordination::relay_urls(&file),
            connect_timeout_ms: timeout,
            request_timeout_ms: timeout,
            is_custom: file.relay_url.is_some(),
        })
    }

    /// Saves a custom relay (it replaces the defaults) or, when empty, restores the defaults.
    pub fn set_nostr_relay_url(&self, raw: String) -> Result<Option<String>, CoreError> {
        self.require_unlocked()?;
        let url = nostr_relay::normalize_relay_url(&raw)?;
        coordination::update(self.data_dir(), |file| file.relay_url = url.clone())?;
        Ok(url)
    }

    /// Shares the stored intent `intent_id` with the saved co-signers, as the extension's
    /// `shareIntent` (`multisig-coordination-ops.ts:322-374`) at the host clock `now` (Unix
    /// seconds): the saved contacts on the multisig's network whose Stark key is a signer in the
    /// intent's own snapshot, one per Nostr key, this wallet's excluded; the package
    /// (`MultisigIntent.package`) must fit 32 KiB. Any intent state may be shared. Every wrap is
    /// built or none is.
    pub fn share_multisig_intent(
        &self,
        intent_id: String,
        now: u64,
    ) -> Result<Arc<NostrPublishPlan>, CoreError> {
        if intent_id.is_empty() || utf16_len(&intent_id) > MAX_INTENT_ID_LENGTH {
            return Err(refused("invalid Nostr multisig share request"));
        }
        let saved = contacts::load(self.data_dir())?;
        let relay_urls = coordination::relay_urls(&coordination::load(self.data_dir())?);
        self.with_session(true, |session| {
            let intent = multisig_intents::get(self.data_dir(), &intent_id)?
                .ok_or_else(|| refused("Argent multisig intent not found"))?;
            let record = self.multisig_record(&intent.account_id)?;
            let vault = &session.payload;
            let recipients = coordination::cosigner_recipients(
                vault,
                &saved,
                &record.network_id,
                &intent.config_snapshot.signer_guids,
            )?;
            let content = intent.package().to_json();
            if !wallet_core::nostr::is_application_data(&content) {
                return Err(refused(
                    "This intent is too large for secure relay sharing. Copy the intent package instead",
                ));
            }
            NostrPublishPlan::wrap(
                vault,
                &recipients,
                coordination::MULTISIG_NOSTR_IDENTIFIER,
                &content,
                now,
                &relay_urls,
                None,
            )
        })
    }

    /// Starts a coordination sync for one shared account at the host clock `now` (Unix seconds).
    pub fn coordination_sync_begin(
        &self,
        multisig_id: String,
        now: u64,
    ) -> Result<Arc<NostrSyncPlan>, CoreError> {
        let own = self.nostr_public_key()?;
        let file = multisig_store::load(self.data_dir())?;
        let record = file
            .records
            .iter()
            .find(|record| record.id == multisig_id)
            .ok_or_else(not_found)?;
        let coordination_file = coordination::load(self.data_dir())?;
        let relays = coordination::relay_urls(&coordination_file);
        let checkpoint = coordination::checkpoint(&coordination_file, &record.id, &relays);
        // A clock past `i64::MAX` saturates; the judge then refuses the unsafe `since`.
        let now_seconds = i64::try_from(now).unwrap_or(i64::MAX);
        let since = nostr_sync_since(
            now_seconds,
            checkpoint.and_then(|c| i64::try_from(c.synced_at).ok()),
            coordination::sync_lookbacks(),
        );
        let seen: HashSet<String> = checkpoint
            .map(|c| c.event_ids.iter().cloned().collect())
            .unwrap_or_default();
        Ok(Arc::new(NostrSyncPlan {
            judge: SyncJudge::new(&own, since, relays, seen.clone())?.not_after(
                now_seconds.saturating_add(coordination::NOSTR_WRAP_FUTURE_SKEW_SECONDS),
            ),
            record_id: record.id.clone(),
            now,
            seen,
            stage: Mutex::new(Stage::Relays),
        }))
    }
}
