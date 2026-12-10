//! A coordination sync past its relays (`ffi_coordination.rs`): opening the wraps and importing
//! every trusted package, as the extension's `recordOpenedWraps` and `importSharedIntent`
//! (`multisig-coordination-ops.ts`) do, one fresh `MultisigStateRead` per import.

use std::collections::VecDeque;
use std::sync::Arc;

use zeroize::Zeroize;

use wallet_core::accounts::multisig_records::Authority;
use wallet_core::nostr::sync_window::{is_wrap_past_retry, retryable_synced_at};
use wallet_core::send::multisig_import::ImportError;
use wallet_core::send::multisig_intent::{IntentPackage, IntentState, SigningIntent};
use wallet_core::send::multisig_review::CallReviewError;

use crate::clock::ClockReading;
use crate::coordination::{self, Checkpoint};
use crate::ffi_coordination::{
    not_found, CoordinationSyncOutcome, CoordinationSyncStep, NostrSyncPlan, Stage,
};
use crate::multisig_rpc::MultisigStateRead;
#[path = "ffi_coordination_authority.rs"]
mod authority;
use crate::multisig_store::{self, Record};
use crate::multisig_tx_import::ImportRefusal;
use crate::networks::NetworkId;
use crate::nostr::NostrApplicationData;
use crate::portfolio::tokens::TokenPreferences;
use crate::privacy::callsets::{relay_invite, Authorization};
use crate::privacy::multisig_key::is_key_offer;
use crate::{contacts, multisig_intents, nostr, CoreError, WalletCore};
use authority::{fresh_authority, needs_proof_observation, proof_observation_read};
use wallet_core::js::json::JsValue;

/// A trusted package waiting for its read.
struct Queued {
    event_id: String,
    created_at: u64,
    package: Package,
}

/// `recordOpenedWraps`' state, bound to the session it was opened in.
pub(crate) struct Importing {
    generation: u64,
    record: Record,
    network: NetworkId,
    tokens: Arc<TokenPreferences>,
    queue: VecDeque<Queued>,
    pending: Option<(Queued, Arc<MultisigStateRead>, ClockReading)>,
    receipted: Vec<String>,
    /// Wraps that do not open under this wallet's coordination key, and never will: receipted
    /// after `receipted` (so the seen cap drops them first) but not counted as received.
    unopened: Vec<String>,
    intent_ids: Vec<String>,
    oldest_retryable: Option<u64>,
    now: u64,
}

impl Importing {
    /// One wrap settled. A retryable wrap older than the first-sync lookback is final too
    /// (`isWrapPastRetry`); the rest hold `syncedAt` back to the oldest of them.
    fn note(&mut self, event_id: &str, created_at: u64, is_final: bool) {
        let lookbacks = coordination::sync_lookbacks();
        if is_final || is_wrap_past_retry(created_at, self.now as f64, lookbacks) {
            if !self.receipted.iter().any(|id| id == event_id) {
                self.receipted.push(event_id.to_string());
            }
        } else {
            let oldest = self.oldest_retryable.unwrap_or(created_at).min(created_at);
            self.oldest_retryable = Some(oldest);
        }
    }
}

enum Package {
    Intent(Box<IntentPackage>),
    Key(Box<nostr::NostrEvent>),
    CallSet {
        authorization: Box<Authorization>,
        sender: String,
    },
    RelayInvite {
        invite: Box<JsValue>,
        sender: String,
    },
}

/// What opening one wrap decided before any chain read.
enum Triage {
    Settled { is_final: bool },
    Import(Package),
    Key,
}

fn triage(
    opened: &NostrApplicationData,
    saved: &[contacts::Entry],
    record: &Record,
    stored: Option<&Authority>,
) -> Triage {
    let sender = opened.sender_public_key.as_str();
    if opened.identifier == coordination::MULTISIG_STRK20_KEY_IDENTIFIER
        || opened.identifier == coordination::MULTISIG_STRK20_AUTHORIZATION_IDENTIFIER
    {
        let trusted = nostr::is_public_key(sender)
            && coordination::is_saved_nostr_contact(saved, sender, &record.network_id);
        return match (trusted, opened.identifier.as_str()) {
            (true, coordination::MULTISIG_STRK20_KEY_IDENTIFIER) => {
                if is_key_offer(record, &opened.content) {
                    Triage::Key
                } else {
                    Triage::Settled { is_final: true }
                }
            }
            (true, _) => {
                match Authorization::parse(&opened.content) {
                    Some(auth) if auth.account_id == record.id => {
                        Triage::Import(Package::CallSet {
                            authorization: Box::new(auth),
                            sender: sender.into(),
                        })
                    }
                    // Anything else that does not parse never will (`parsedPackage`), and a
                    // package for another multisig is final.
                    _ => match relay_invite::package_invite(&opened.content) {
                        Some(invite)
                            if invite.get("accountId").and_then(JsValue::as_str)
                                == Some(record.id.as_str()) =>
                        {
                            Triage::Import(Package::RelayInvite {
                                invite: Box::new(invite),
                                sender: sender.into(),
                            })
                        }
                        _ => Triage::Settled { is_final: true },
                    },
                }
            }
            _ => Triage::Settled { is_final: true },
        };
    }
    authority::triage_intent(opened, saved, record, stored)
}

/// `sharedIntentHasUpdate`: the package is new here, or adds a signer to a collecting or ready
/// intent.
fn has_update(current: Option<&SigningIntent>, incoming: &SigningIntent) -> bool {
    let Some(current) = current else {
        return true;
    };
    matches!(current.state, IntentState::Collecting | IntentState::Ready)
        && incoming.signatures.iter().any(|signature| {
            !current
                .signatures
                .iter()
                .any(|stored| stored.public_key == signature.public_key)
        })
}

/// `FINAL_IMPORT_REFUSALS`, plus the call-safety refusals the extension throws
/// (`requireSafeArgentMultisigCalls`, the signer-change review), which it settles as final too.
/// Anything else (a read that did not finish, a call this wallet may accept once it trusts more,
/// a full store, storage) is opened again by a later sync.
fn is_final(refusal: &ImportRefusal) -> bool {
    match refusal {
        ImportRefusal::Import(
            ImportError::AuthorityUnavailable
            | ImportError::UnsupportedClass
            | ImportError::ReadForAnotherAccount
            | ImportError::Review(
                CallReviewError::MissingCurrentConfig
                | CallReviewError::PoisonedRecipient
                | CallReviewError::PoisonedSpender,
            ),
        ) => false,
        ImportRefusal::Import(_) => true,
        ImportRefusal::Wallet(CoreError::InvalidInput { reason }) => [
            "Argent multisig intent invalid",
            "Argent multisig intent conflict",
        ]
        .contains(&reason.as_str()),
        ImportRefusal::Wallet(_) => false,
    }
}

#[uniffi::export]
impl WalletCore {
    /// Opens the unseen candidates the relays returned and starts importing the trusted ones
    /// over the person's tracked `tokens` (the review's, as `import_multisig_intent`). A wrap
    /// that does not open is receipted without being counted: it never will open, and left unseen
    /// fifty of them would fill every later sync's candidates (audit M2; the extension skips
    /// them). Returns the first read to drive, or `Done`.
    /// A lock, or a new session, before `Done` stops the sync with `Locked` and records nothing.
    pub fn coordination_sync_open(
        &self,
        plan: Arc<NostrSyncPlan>,
        tokens: Arc<TokenPreferences>,
    ) -> Result<CoordinationSyncStep, CoreError> {
        let mut stage = plan.stage();
        if !matches!(*stage, Stage::Relays) {
            return Err(sync_refused("this sync was already opened"));
        }
        let candidates = plan.judge.candidates()?;
        let generation = self.session_generation().ok_or(CoreError::Locked)?;
        let record = self
            .multisig_record(&plan.record_id)
            .map_err(|_| not_found())?;
        let network = NetworkId::from_catalog_id(&record.network_id).ok_or_else(not_found)?;
        let saved = contacts::load(self.data_dir())?;
        let stored = multisig_store::authority(&multisig_store::load(self.data_dir())?, &record);
        let mut importing = Importing {
            generation,
            record,
            network,
            tokens,
            queue: VecDeque::new(),
            pending: None,
            receipted: Vec::new(),
            unopened: Vec::new(),
            intent_ids: Vec::new(),
            oldest_retryable: None,
            now: plan.now,
        };
        for event in candidates
            .iter()
            .filter(|event| !plan.seen.contains(&event.id))
        {
            let Some(mut opened) = self.with_phrase(|mnemonic| Ok(nostr::open(mnemonic, event)))?
            else {
                importing.unopened.push(event.id.clone());
                continue;
            };
            let triaged = triage(&opened, &saved, &importing.record, stored.as_ref());
            opened.content.zeroize();
            match triaged {
                Triage::Settled { is_final } => {
                    importing.note(&event.id, event.created_at, is_final);
                }
                Triage::Import(package) => importing.queue.push_back(Queued {
                    event_id: event.id.clone(),
                    created_at: event.created_at,
                    package,
                }),
                Triage::Key => importing.queue.push_back(Queued {
                    event_id: event.id.clone(),
                    created_at: event.created_at,
                    package: Package::Key(Box::new(event.clone())),
                }),
            }
        }
        // Install key offers first while preserving their relative order. A CallSet
        // without an available key still holds back the checkpoint across syncs.
        importing
            .queue
            .make_contiguous()
            .sort_by_key(|item| !matches!(item.package, Package::Key(_)));
        *stage = Stage::Importing(Box::new(importing));
        self.advance_sync(&plan, &mut stage)
    }

    /// Imports the package `read` was handed out for (`read` must be the one the last step
    /// returned, driven to its end) and returns the next step. One refused package never stops
    /// the sync: a final refusal is receipted, a passing one tried again by the next sync.
    pub fn coordination_sync_import(
        &self,
        plan: Arc<NostrSyncPlan>,
        read: Arc<MultisigStateRead>,
    ) -> Result<CoordinationSyncStep, CoreError> {
        let mut stage = plan.stage();
        let Stage::Importing(importing) = &mut *stage else {
            return Err(sync_refused("this sync is not importing"));
        };
        let Some((next, pending, started)) = importing.pending.take() else {
            return Err(sync_refused("this sync is not waiting for a read"));
        };
        if !Arc::ptr_eq(&pending, &read) {
            importing.pending = Some((next, pending, started));
            return Err(sync_refused("not the read this sync asked for"));
        }
        if let Err(error) = self.require_session(importing.generation) {
            *stage = Stage::Over;
            return Err(error);
        }
        let settled = match &next.package {
            Package::Intent(package) => self.sync_intent(importing, package, &read),
            Package::Key(event) => self.sync_key(importing, event, &read, &started),
            Package::RelayInvite { invite, sender } => {
                strk20(fresh_authority(self, &read, &started).map(|authority| {
                    self.import_strk20_relay_invite(
                        importing.generation,
                        &importing.record,
                        sender,
                        authority,
                        invite,
                        &importing.tokens,
                        importing.now,
                    )
                }))
            }
            Package::CallSet {
                authorization,
                sender,
            } => strk20(fresh_authority(self, &read, &started).map(|authority| {
                self.import_strk20_callset(
                    importing.generation,
                    &importing.record,
                    sender,
                    authority,
                    *authorization.clone(),
                )
            })),
        };
        match settled {
            Ok(is_final) => importing.note(&next.event_id, next.created_at, is_final),
            Err(error) => {
                *stage = Stage::Over;
                return Err(error);
            }
        }
        self.advance_sync(&plan, &mut stage)
    }
}

/// A STRK20 package's import: a lock stops the sync, any other failure (or no read) retries.
fn strk20(imported: Option<Result<bool, CoreError>>) -> Result<bool, CoreError> {
    match imported {
        Some(Err(CoreError::Locked)) => Err(CoreError::Locked),
        Some(Ok(finalized)) => Ok(finalized),
        _ => Ok(false),
    }
}

fn sync_refused(reason: &str) -> CoreError {
    CoreError::InvalidInput {
        reason: reason.into(),
    }
}

impl WalletCore {
    /// `isRemovedIntent` for an intent not stored (`current`): a relay can serve a removed
    /// intent again under any event id, so the removal itself keeps it out, for good. `None`
    /// when the coordination file is unreadable, which the next sync tries again.
    fn kept_out(&self, intent: &SigningIntent, current: Option<&SigningIntent>) -> Option<bool> {
        if current.is_some() {
            return Some(false);
        }
        let file = coordination::load(self.data_dir()).ok()?;
        Some(coordination::is_removed_intent(
            &file,
            &intent.account_id,
            &intent.id,
        ))
    }

    fn require_session(&self, generation: u64) -> Result<(), CoreError> {
        if self.session_generation() == Some(generation) {
            Ok(())
        } else {
            Err(CoreError::Locked)
        }
    }

    fn sync_intent(
        &self,
        importing: &mut Importing,
        package: &IntentPackage,
        read: &MultisigStateRead,
    ) -> Result<bool, CoreError> {
        let intent = &package.intent;
        let removed = multisig_intents::get(self.data_dir(), &intent.id)
            .ok()
            .and_then(|current| self.kept_out(intent, current.as_ref()));
        match removed {
            Some(true) => Ok(true),
            None => Ok(false),
            Some(false) => match self.import_package(package, read, &importing.tokens) {
                Ok(intent) => {
                    if !importing.intent_ids.contains(&intent.id) {
                        importing.intent_ids.push(intent.id);
                    }
                    Ok(!matches!(intent.state, IntentState::Ready)
                        || intent.prepared.proof_facts.is_none())
                }
                Err(ImportRefusal::Wallet(CoreError::Locked)) => Err(CoreError::Locked),
                Err(refusal) => Ok(is_final(&refusal)),
            },
        }
    }

    fn sync_key(
        &self,
        importing: &Importing,
        event: &nostr::NostrEvent,
        read: &MultisigStateRead,
        started: &ClockReading,
    ) -> Result<bool, CoreError> {
        let Some((_, guids)) = fresh_authority(self, read, started) else {
            return Ok(false);
        };
        let guids = guids.iter().map(crate::felt::canonical).collect::<Vec<_>>();
        match self.import_multisig_strk20_key(
            importing.generation,
            &importing.record,
            event,
            &guids,
        ) {
            Err(CoreError::Locked) => Err(CoreError::Locked),
            other => Ok(other.unwrap_or(false)),
        }
    }

    /// Settles queued packages that need no import, hands out the next read, or records the
    /// checkpoint and ends the sync.
    fn advance_sync(
        &self,
        plan: &NostrSyncPlan,
        stage: &mut Stage,
    ) -> Result<CoordinationSyncStep, CoreError> {
        let Stage::Importing(importing) = stage else {
            return Err(sync_refused("this sync is not importing"));
        };
        if let Err(error) = self.require_session(importing.generation) {
            *stage = Stage::Over;
            return Err(error);
        }
        while let Some(next) = importing.queue.pop_front() {
            if let Package::Intent(package) = &next.package {
                let intent = &package.intent;
                let Ok(current) = multisig_intents::get(self.data_dir(), &intent.id) else {
                    importing.note(&next.event_id, next.created_at, false);
                    continue;
                };
                let Some(removed) = self.kept_out(intent, current.as_ref()) else {
                    importing.note(&next.event_id, next.created_at, false);
                    continue;
                };
                if removed
                    || (!needs_proof_observation(intent) && !has_update(current.as_ref(), intent))
                {
                    importing.note(&next.event_id, next.created_at, true);
                    continue;
                }
            }
            let read = match &next.package {
                Package::Intent(package) if needs_proof_observation(&package.intent) => {
                    proof_observation_read(
                        importing.network,
                        &importing.record.address,
                        &package.intent,
                        importing.now,
                    )?
                }
                _ => MultisigStateRead::new(importing.network, importing.record.address.clone())?,
            };
            importing.pending = Some((next, read.clone(), self.now()));
            return Ok(CoordinationSyncStep::Read { read });
        }
        let Stage::Importing(importing) = std::mem::replace(stage, Stage::Over) else {
            return Err(sync_refused("this sync is not importing"));
        };
        let Importing {
            record,
            mut receipted,
            unopened,
            intent_ids,
            oldest_retryable,
            now,
            ..
        } = *importing;
        let outcome = CoordinationSyncOutcome {
            received: receipted.len() as u32,
            imported: intent_ids.len() as u32,
            intent_ids,
        };
        // Two relays may serve one id, opened or not: a checkpoint holds each once.
        for id in unopened {
            if !receipted.contains(&id) {
                receipted.push(id);
            }
        }
        // As the extension, a checkpoint write failure does not fail the sync.
        let synced_at = retryable_synced_at(
            i64::try_from(now).unwrap_or(i64::MAX),
            oldest_retryable.and_then(|at| i64::try_from(at).ok()),
            coordination::sync_lookbacks(),
        );
        let checkpoint = Checkpoint {
            account_id: record.id,
            event_ids: receipted,
            relay_urls: plan.judge.relay_urls(),
            synced_at: u64::try_from(synced_at).unwrap_or(0),
        };
        let _ = coordination::update(self.data_dir(), |file| {
            coordination::record_sync(file, checkpoint);
            file.held.clear();
        });
        Ok(CoordinationSyncStep::Done { outcome })
    }
}
