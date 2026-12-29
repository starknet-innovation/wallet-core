//! Home's read-only flag (`handleAccountSignability`, the extension's
//! `background/accounts/account-signability.ts:55-160`, issue 545): whether this wallet can sign
//! for an account, and, for a phrase-recoverable restriction (a Ready guardian, a Braavos 2FA
//! signer), where its removal stands.
//!
//! Advisory, as there: every read is at `latest`, and a failed deployment or restriction read
//! answers "signs" rather than alarm on an RPC flake; a failed recovery read drops only the
//! recovery state. The send plan keeps its authoritative fail-closed checks (`send::plan_probe`).
//!
//! The restriction is `advisory`'s, over the same reads in the extension's order (Braavos's
//! `get_deferred_remove_signers` and block only behind a 2FA signer), with one class read where
//! the extension reads it twice (its deployment check, then the probe's own).

use super::advisory::{self, Gathered, Read, Restriction};
use super::AccountFamily;
use crate::rpc::{envelope, Request};
use crate::send::escape::{self, EscapeStatus, GuardianBackup, PendingChangeKind};
use crate::send::judge::{self, Answer, ClassValue};
use crate::send::types::{Account, Authorization};
use crate::{felt, Error, Felt};

/// Why the account is read-only (`readOnly: true`'s `reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOnlyReason {
    /// An undeployed Braavos account on the deployment class: it sends once deployed.
    Undeployed,
    /// An undeployed Braavos account on an older base class: view-only.
    Braavos,
    Guardian,
    StrongSigner,
    OwnerChanged,
    OwnerType,
    Release,
}

/// `AccountRecoveryState["stage"]` (Ready only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryStage {
    BackupGuardian,
    BackupUnknown,
    Pending,
    Ready,
    Expired,
    OwnerEscape,
    GuardianChange,
}

/// `AccountRecoveryState`: the delay a removal takes, when a running one takes effect (Braavos)
/// or can be completed (Ready, with `expires_at` ending that window), and Ready's stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryState {
    pub delay_seconds: u64,
    pub expires_at: Option<u64>,
    pub pending_until: Option<u64>,
    pub stage: Option<RecoveryStage>,
}

/// The verdict: `read_only` with its `reason`, and a recoverable restriction's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signability {
    pub read_only: bool,
    pub reason: Option<ReadOnlyReason>,
    pub recovery: Option<RecoveryState>,
}

impl Signability {
    const SIGNS: Self = Self {
        read_only: false,
        reason: None,
        recovery: None,
    };

    fn read_only(reason: ReadOnlyReason, recovery: Option<RecoveryState>) -> Self {
        Self {
            read_only: true,
            reason: Some(reason),
            recovery,
        }
    }
}

/// What a recovery read answered.
#[derive(Debug, Clone)]
enum Reply {
    Felts(Vec<Felt>),
    /// A JSON-RPC error that is the account's answer.
    Refused,
    /// No answer: the fetch failed, or the node missed the block (both retried in the
    /// extension, and so never an answer from the account).
    Lost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Class,
    Call(Read),
    Block,
    Done,
}

/// The read for one account, one request at a time.
#[derive(Debug)]
pub struct SignabilityRead {
    family: Option<AccountFamily>,
    address: Felt,
    public_key: Felt,
    authorizations: Vec<Authorization>,
    deployable: bool,
    phase: Phase,
    next_id: u64,
    pending: Option<u64>,
    gathered: Gathered,
    block_time: Option<u64>,
    replies: Vec<(Read, Reply)>,
    verdict: Option<Signability>,
}

impl SignabilityRead {
    /// Starts the read for `account`. Only a Ready or Braavos account is read; any other signs
    /// at once. `deployable` is whether an undeployed Braavos account is on the class this wallet
    /// deploys (`isDeployableBraavos`).
    pub fn new(account: &Account, deployable: bool) -> Self {
        let family = match account.authorization {
            Authorization::ArgentSignerArray { .. } => Some(AccountFamily::Argent),
            Authorization::Braavos { .. } => Some(AccountFamily::Braavos),
            _ => None,
        };
        Self {
            family,
            address: account.address,
            public_key: account.public_key,
            authorizations: vec![account.authorization.clone()],
            deployable,
            phase: if family.is_some() {
                Phase::Class
            } else {
                Phase::Done
            },
            next_id: 1,
            pending: None,
            gathered: Gathered::default(),
            block_time: None,
            replies: Vec::new(),
            verdict: family.is_none().then_some(Signability::SIGNS),
        }
    }

    /// The verdict, once the read is over.
    pub fn verdict(&self) -> Option<Signability> {
        self.verdict
    }

    /// The next request to send, or `None` once the read is over.
    pub fn next_request(&mut self) -> Option<Request> {
        let id = match self.pending {
            Some(id) => id,
            None => {
                let id = self.next_id;
                self.next_id += 1;
                id
            }
        };
        let request = match self.phase {
            Phase::Class => Request::new(
                id,
                envelope(
                    id,
                    "starknet_getClassHashAt",
                    serde_json::json!({
                        "block_id": "latest",
                        "contract_address": felt::canonical(&self.address),
                    }),
                ),
            ),
            Phase::Call(read) => {
                Request::new(id, advisory::body(id, read, &self.address, &Felt::ZERO)?)
            }
            Phase::Block => Request::bounded(
                id,
                envelope(
                    id,
                    "starknet_getBlockWithTxHashes",
                    serde_json::json!({ "block_id": "latest" }),
                ),
                advisory::BLOCK_RESPONSE_BYTES,
            ),
            Phase::Done => return None,
        };
        self.pending = Some(id);
        Some(request)
    }

    /// Judges the reply to the pending request. A body for any other id is refused and changes
    /// nothing.
    pub fn accept_response(&mut self, id: u64, body: &str) -> Result<(), Error> {
        if self.pending != Some(id) {
            return Err(Error::rpc("response does not answer this request"));
        }
        self.pending = None;
        let max = match self.phase {
            Phase::Block => advisory::BLOCK_RESPONSE_BYTES,
            _ => crate::rpc::MAX_RESPONSE_BYTES,
        };
        self.advance(judge::answer_within(body, id, max));
        Ok(())
    }

    /// The host could not complete the pending request.
    pub fn transport_failed(&mut self, id: u64) {
        if self.pending == Some(id) {
            self.pending = None;
            self.advance(None);
        }
    }

    fn finish(&mut self, verdict: Signability) {
        self.verdict = Some(verdict);
        self.phase = Phase::Done;
    }

    fn advance(&mut self, answer: Option<Answer>) {
        let Some(family) = self.family else {
            return self.finish(Signability::SIGNS);
        };
        match self.phase {
            Phase::Class => match judge::class_value(answer) {
                ClassValue::Class(class) => {
                    self.gathered.live_class = Some(class);
                    if advisory::signs_for(&self.authorizations, family, &class) {
                        self.phase = Phase::Call(match family {
                            AccountFamily::Braavos => Read::Signers,
                            _ => Read::Owner,
                        });
                    } else {
                        self.finish(Signability::read_only(ReadOnlyReason::Release, None));
                    }
                }
                ClassValue::Undeployed => self.finish(match family {
                    AccountFamily::Braavos if self.deployable => {
                        Signability::read_only(ReadOnlyReason::Undeployed, None)
                    }
                    AccountFamily::Braavos => Signability::read_only(ReadOnlyReason::Braavos, None),
                    _ => Signability::SIGNS,
                }),
                // A failed read is no verdict, never "undeployed".
                ClassValue::NodeError | ClassValue::Unreadable => self.finish(Signability::SIGNS),
            },
            Phase::Block => {
                self.block_time = judge::block_timestamp(answer).ok();
                self.restricted();
            }
            Phase::Call(read) => self.on_call(read, answer),
            Phase::Done => {}
        }
    }

    fn on_call(&mut self, read: Read, answer: Option<Answer>) {
        let reply = match &answer {
            None => Reply::Lost,
            _ if judge::block_not_found(&answer) => Reply::Lost,
            Some(Answer::Error { .. }) => Reply::Refused,
            Some(Answer::Result(_)) => match judge::call_felts(answer) {
                Ok(felts) => Reply::Felts(felts),
                Err(_) => Reply::Refused,
            },
        };
        match read {
            Read::EscapeAndStatus
            | Read::SecurityPeriod
            | Read::GuardianBackup
            | Read::ExecutionDelay
            | Read::PoolKey => {
                self.replies.push((read, reply));
                self.phase = match read {
                    Read::EscapeAndStatus => Phase::Call(Read::SecurityPeriod),
                    Read::SecurityPeriod => Phase::Call(Read::GuardianBackup),
                    _ => return self.recovered(),
                };
            }
            Read::Owner | Read::OwnerType | Read::Guardian | Read::Signers | Read::Deferred => {
                // A restriction read that did not answer: the probe failed, so the account signs.
                let Reply::Felts(felts) = reply else {
                    return self.finish(Signability::SIGNS);
                };
                self.gathered.reads.insert(read, Some(felts));
                self.phase = match read {
                    Read::Owner => Phase::Call(Read::OwnerType),
                    Read::OwnerType => Phase::Call(Read::Guardian),
                    Read::Signers if self.strong() => Phase::Call(Read::Deferred),
                    Read::Deferred if self.needs_block() => Phase::Block,
                    _ => return self.restricted(),
                };
            }
        }
    }

    fn strong(&self) -> bool {
        let signers = self
            .gathered
            .reads
            .get(&Read::Signers)
            .and_then(Option::as_deref);
        signers
            .and_then(crate::send::plan_probe::braavos_signers)
            .is_some_and(|(first, strong)| first == Some(self.public_key) && strong)
    }

    fn needs_block(&self) -> bool {
        self.family.is_some_and(|family| {
            advisory::needs_block(
                family,
                &self.gathered,
                &self.public_key,
                &self.authorizations,
            )
        })
    }

    /// The restriction reads are in: a recoverable one reads where its removal stands.
    fn restricted(&mut self) {
        let Some(family) = self.family else {
            return self.finish(Signability::SIGNS);
        };
        let restriction = advisory::restriction(
            family,
            &self.gathered,
            &self.public_key,
            self.block_time,
            &self.authorizations,
        );
        match restriction {
            None => self.finish(Signability::SIGNS),
            Some(Restriction::Guardian) => self.phase = Phase::Call(Read::EscapeAndStatus),
            Some(Restriction::StrongSigner) => self.phase = Phase::Call(Read::ExecutionDelay),
            Some(other) => self.finish(Signability::read_only(reason(other), None)),
        }
    }

    /// The recovery reads are in.
    fn recovered(&mut self) {
        let (reason, recovery) = match self.family {
            Some(AccountFamily::Braavos) => (ReadOnlyReason::StrongSigner, self.braavos_recovery()),
            _ => (ReadOnlyReason::Guardian, self.argent_recovery()),
        };
        self.finish(Signability::read_only(reason, recovery));
    }

    fn reply(&self, read: Read) -> Option<&Reply> {
        self.replies
            .iter()
            .find_map(|(r, reply)| (*r == read).then_some(reply))
    }

    /// `getBraavosRecoveryState`: the pending removal's expiry (the restriction's own read of
    /// it) and the delay a new one takes.
    fn braavos_recovery(&self) -> Option<RecoveryState> {
        let Some(Reply::Felts(delay)) = self.reply(Read::ExecutionDelay) else {
            return None;
        };
        let expire_at = self
            .gathered
            .reads
            .get(&Read::Deferred)
            .and_then(Option::as_deref)
            .and_then(<[Felt]>::first)
            .copied()
            .unwrap_or(Felt::ZERO);
        let pending_until = if expire_at == Felt::ZERO {
            None
        } else {
            Some(escape::seconds(&expire_at)?)
        };
        Some(RecoveryState {
            delay_seconds: escape::braavos_delay(delay)?,
            expires_at: None,
            pending_until,
            stage: None,
        })
    }

    /// `recoveryState`'s guardian half over `getArgentRecoveryState`: any of its three reads
    /// lost, or the escape or period refused or unrecognised, leaves no state; a refused backup
    /// read is `backup-unknown`.
    fn argent_recovery(&self) -> Option<RecoveryState> {
        let (Some(Reply::Felts(escape_felts)), Some(Reply::Felts(period))) = (
            self.reply(Read::EscapeAndStatus),
            self.reply(Read::SecurityPeriod),
        ) else {
            return None;
        };
        let backup = match self.reply(Read::GuardianBackup)? {
            Reply::Felts(felts) => escape::guardian_backup(Some(felts)),
            Reply::Refused => GuardianBackup::Unknown,
            Reply::Lost => return None,
        };
        let state = escape::escape_state(escape_felts, period).ok()?;
        let delay_seconds = state.security_period;
        let stage = |stage| RecoveryState {
            delay_seconds,
            expires_at: None,
            pending_until: None,
            stage: Some(stage),
        };
        match backup {
            GuardianBackup::Present => return Some(stage(RecoveryStage::BackupGuardian)),
            GuardianBackup::Unknown => return Some(stage(RecoveryStage::BackupUnknown)),
            GuardianBackup::Absent => {}
        }
        if let Some(change) = state.pending_change {
            return Some(stage(match change.kind {
                PendingChangeKind::OwnerEscape => RecoveryStage::OwnerEscape,
                PendingChangeKind::GuardianChange => RecoveryStage::GuardianChange,
            }));
        }
        let live = match state.status {
            EscapeStatus::None => return None,
            EscapeStatus::Pending => RecoveryStage::Pending,
            EscapeStatus::Ready => RecoveryStage::Ready,
            EscapeStatus::Expired => RecoveryStage::Expired,
        };
        Some(RecoveryState {
            delay_seconds,
            expires_at: Some(state.expires_at?),
            pending_until: Some(state.ready_at?),
            stage: Some(live),
        })
    }
}

fn reason(restriction: Restriction) -> ReadOnlyReason {
    match restriction {
        Restriction::Guardian => ReadOnlyReason::Guardian,
        Restriction::StrongSigner => ReadOnlyReason::StrongSigner,
        Restriction::OwnerChanged => ReadOnlyReason::OwnerChanged,
        Restriction::OwnerType => ReadOnlyReason::OwnerType,
        Restriction::Release => ReadOnlyReason::Release,
    }
}
