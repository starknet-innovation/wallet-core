//! Sponsored deployment attempts (audit A17), the extension's `pending-deployments.ts`: one
//! entry per account, made before the relay hears anything, in a public file of its own
//! (`{"version": 1, "entries": [...]}`; Bramble's name and numbers are `bramble-core`'s
//! `sponsored_deploy`).
//!
//! An entry opens a bounded hold ([`PendingPolicy::hold_ms`]) during which the plan's deploy
//! routes refuse (`PlanHost::deployment_held`). The hold is measured on the host's monotonic
//! clock and scoped to one boot, so a reboot ends it, where the extension reads its wall clock;
//! refusal windows and `since` stay on the host's wall clock (`unix_ms`), since a gateway's
//! budget resets at 00:00 UTC. The entry outlives its hold as a marker: an account whose attempt
//! was accepted or lost is never offered sponsorship again. A marker is deleted only when the
//! chain shows the account deployed; a refusal with a known window becomes a refusal record
//! (no hold, no offer before it ends); an attempt that sent nothing is deleted.
//!
//! A file that cannot be read, is not this document, or holds more than
//! [`PendingPolicy::limit`] valid entries loads as empty and unreadable: no hold, so self-paid
//! deploys and sends go ahead, but no sponsorship, and it is never written. Invalid entries are
//! dropped one by one; the first of two for one account wins. Every method but `load` and `save`
//! works on the loaded copy; the caller saves after a change, under its own lock. Public data
//! only: a network, an address, times, a boot id and a transaction hash.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::host::{ClockReading, Storage};
use crate::{felt, Felt, NetworkId};

/// A wallet's numbers for the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingPolicy {
    /// The storage key.
    pub file: &'static str,
    /// Most entries kept; a full store refuses a new attempt rather than evict a marker.
    pub limit: usize,
    /// How long an attempt holds the account's deploy routes, in monotonic milliseconds.
    pub hold_ms: u64,
}

/// The two clocks an attempt is read on: the wall clock for `since` and refusal windows, the
/// monotonic one for the hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptTime {
    pub unix_ms: u64,
    pub clock: ClockReading,
}

/// The account an entry belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingAccount {
    pub network: NetworkId,
    pub address: Felt,
}

/// One stored attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEntry {
    pub account: PendingAccount,
    /// Wall clock (ms) when the attempt or refusal was recorded.
    pub since: u64,
    /// The hold's end on the monotonic clock of boot `hold_boot`; zero when there is none.
    pub hold_until: u64,
    pub hold_boot: Option<String>,
    /// A refusal record: no offer before this wall-clock time (ms).
    pub refused_until: Option<u64>,
    /// The relay's hash for an accepted broadcast: its claim, never proof.
    pub hash: Option<Felt>,
}

impl PendingEntry {
    /// Whether the hold stands at `time`: same boot, before its end.
    pub fn held(&self, time: &AttemptTime) -> bool {
        self.hold_until > 0
            && self.hold_boot.as_deref() == Some(time.clock.boot_id.as_str())
            && time.clock.monotonic_ms < self.hold_until
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireEntry {
    address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hold_boot: Option<String>,
    hold_until: u64,
    network_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refused_until: Option<u64>,
    since: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    version: u32,
    entries: Vec<Value>,
}

const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
/// Far above 256 entries' worth; a larger file is not one this store wrote.
const MAX_FILE_BYTES: usize = 1 << 20;

// `isEntry`: a non-zero felt address, a known network, safe non-negative integer times, a
// non-zero felt hash, and no other key.
fn entry(value: Value) -> Option<PendingEntry> {
    let wire: WireEntry = serde_json::from_value(value).ok()?;
    let times = [Some(wire.since), Some(wire.hold_until), wire.refused_until];
    times
        .iter()
        .flatten()
        .all(|time| *time <= MAX_SAFE_INTEGER)
        .then_some(())?;
    let hash = match &wire.hash {
        Some(hash) => Some(felt::parse_non_zero(hash)?),
        None => None,
    };
    Some(PendingEntry {
        account: PendingAccount {
            network: NetworkId::from_catalog_id(&wire.network_id)?,
            address: felt::parse_non_zero(&wire.address)?,
        },
        since: wire.since,
        hold_until: wire.hold_until,
        hold_boot: wire.hold_boot,
        refused_until: wire.refused_until,
        hash,
    })
}

fn wire(entry: &PendingEntry) -> WireEntry {
    WireEntry {
        address: felt::canonical(&entry.account.address),
        hash: entry.hash.as_ref().map(felt::canonical),
        hold_boot: entry.hold_boot.clone(),
        hold_until: entry.hold_until,
        network_id: entry.account.network.catalog_id().into(),
        refused_until: entry.refused_until,
        since: entry.since,
    }
}

/// What a reservation found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reserve {
    /// A new entry holds the account.
    Reserved,
    /// The account already has an entry: resolve it, never repeat it.
    Exists,
    /// At the limit, or the store was unreadable: no sponsorship.
    Full,
}

/// The loaded attempts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDeployments {
    policy: PendingPolicy,
    entries: Vec<PendingEntry>,
    readable: bool,
}

impl PendingDeployments {
    /// Reads `policy.file`. No file is an empty, readable store.
    pub fn load(storage: &dyn Storage, policy: PendingPolicy) -> Self {
        let unreadable = Self {
            policy,
            entries: Vec::new(),
            readable: false,
        };
        let file = match storage.read(policy.file) {
            Ok(None) => File {
                version: 1,
                entries: Vec::new(),
            },
            Ok(Some(bytes)) if bytes.len() <= MAX_FILE_BYTES => {
                match serde_json::from_slice::<File>(&bytes) {
                    Ok(file) if file.version == 1 => file,
                    _ => return unreadable,
                }
            }
            _ => return unreadable,
        };
        let mut entries: Vec<PendingEntry> = Vec::new();
        for entry in file.entries.into_iter().filter_map(entry) {
            if !entries.iter().any(|kept| kept.account == entry.account) {
                entries.push(entry);
            }
        }
        if entries.len() > policy.limit {
            return unreadable;
        }
        Self {
            policy,
            entries,
            readable: true,
        }
    }

    /// Whether the load read the store; false means no sponsorship and no writes.
    pub fn readable(&self) -> bool {
        self.readable
    }

    pub fn entries(&self) -> &[PendingEntry] {
        &self.entries
    }

    pub fn entry(&self, account: &PendingAccount) -> Option<&PendingEntry> {
        self.entries.iter().find(|entry| entry.account == *account)
    }

    fn entry_mut(&mut self, account: &PendingAccount) -> Option<&mut PendingEntry> {
        self.entries
            .iter_mut()
            .find(|entry| entry.account == *account)
    }

    /// Check-and-set. Expired refusal records are the only entries it sheds, and it sheds them
    /// even when not full.
    pub fn reserve(&mut self, account: &PendingAccount, time: &AttemptTime) -> Reserve {
        if self.entry(account).is_some() {
            return Reserve::Exists;
        }
        self.entries
            .retain(|entry| entry.refused_until.is_none_or(|until| time.unix_ms < until));
        if !self.readable || self.entries.len() >= self.policy.limit {
            return Reserve::Full;
        }
        self.entries.push(PendingEntry {
            account: *account,
            since: time.unix_ms,
            hold_until: time.clock.monotonic_ms.saturating_add(self.policy.hold_ms),
            hold_boot: Some(time.clock.boot_id.clone()),
            refused_until: None,
            hash: None,
        });
        Reserve::Reserved
    }

    /// Notes the relay's hash on the account's entry, if it has one.
    pub fn record_hash(&mut self, account: &PendingAccount, hash: Felt) {
        if let Some(entry) = self.entry_mut(account) {
            entry.hash = Some(hash);
        }
    }

    /// Makes the account's entry a refusal record: the sponsor said no and nothing was sent, so
    /// no hold, and no offer before `until`.
    pub fn record_refusal(&mut self, account: &PendingAccount, unix_ms: u64, until: u64) {
        let record = PendingEntry {
            account: *account,
            since: unix_ms,
            hold_until: 0,
            hold_boot: None,
            refused_until: Some(until),
            hash: None,
        };
        match self.entry_mut(account) {
            Some(entry) => *entry = record,
            None => self.entries.push(record),
        }
    }

    /// Ends the hold early but keeps the marker.
    pub fn end_hold(&mut self, account: &PendingAccount) {
        if let Some(entry) = self.entry_mut(account) {
            entry.hold_until = 0;
        }
    }

    /// Deletes the entry: the account is deployed, or the attempt sent nothing.
    pub fn forget(&mut self, account: &PendingAccount) {
        self.entries.retain(|entry| entry.account != *account);
    }

    /// Writes the loaded copy (atomically, `Storage::write`); false when the store was
    /// unreadable, which is never overwritten, or the write failed.
    pub fn save(&self, storage: &dyn Storage) -> bool {
        if !self.readable {
            return false;
        }
        let file = serde_json::json!({
            "version": 1,
            "entries": self.entries.iter().map(wire).collect::<Vec<_>>(),
        });
        serde_json::to_vec(&file)
            .ok()
            .is_some_and(|bytes| storage.write(self.policy.file, &bytes).is_ok())
    }

    /// Whether [`attempt_state`](Self::attempt_state) needs the chain: an entry that is not a
    /// refusal record. Only then is the account's class read.
    pub fn needs_chain(&self, account: &PendingAccount) -> bool {
        self.entry(account)
            .is_some_and(|entry| entry.refused_until.is_none())
    }

    /// `sponsoredAttemptState`: the account's attempt against the chain (`on_chain`, read only
    /// when [`needs_chain`](Self::needs_chain)) and Activity (`failed`: whether a row with the
    /// recorded hash was rejected or reverted). The expected class at the address deletes the
    /// entry; a failed attempt transaction ends the hold early only while the chain confirms the
    /// address empty. Changes the loaded copy; the caller saves.
    pub fn attempt_state(
        &mut self,
        account: &PendingAccount,
        time: &AttemptTime,
        on_chain: OnChain,
        failed: impl FnOnce(&Felt) -> bool,
    ) -> AttemptState {
        let Some(entry) = self.entry(account) else {
            return AttemptState::None;
        };
        if let Some(until) = entry.refused_until {
            if time.unix_ms < until {
                return AttemptState::Refused;
            }
            self.forget(account);
            return AttemptState::None;
        }
        if on_chain == OnChain::Deployed {
            self.forget(account);
            return AttemptState::Deployed;
        }
        if !entry.held(time) {
            return AttemptState::MayLand;
        }
        if on_chain != OnChain::Undeployed || !entry.hash.as_ref().is_some_and(failed) {
            return AttemptState::Held;
        }
        self.end_hold(account);
        AttemptState::MayLand
    }
}

/// What the chain shows at the account's address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnChain {
    /// The account's own class.
    Deployed,
    /// Confirmed empty.
    Undeployed,
    /// Another class, or the read failed.
    Unknown,
}

/// What an account's sponsored attempt means now (`SponsoredAttempt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptState {
    /// No attempt.
    None,
    /// The chain shows the account deployed; the entry is gone.
    Deployed,
    /// Inside the hold: the account may be deploying.
    Held,
    /// The hold is over and the account is not confirmed deployed: never offered again.
    MayLand,
    /// The sponsor said no within its window; nothing was sent.
    Refused,
}

#[cfg(test)]
#[path = "sponsored_pending_tests.rs"]
mod tests;
