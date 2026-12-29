//! Finding one of this wallet's own accounts by its pasted address (`docs/PLAN.md` A15b; the
//! extension's `wallet.findOwnAccountByAddress` and first run's `findRecoveryAccountByAddress`,
//! `findAccountByAddress` in `address-import.ts`). Sans-IO, round by round: the host POSTs each
//! round's `primary` bodies through `primary_rpc_urls` (with its usual endpoint fallback) and its
//! `witness` bodies to `witness_rpc_url` alone, and hands the replies back to `submit`.
//!
//! Rounds: the owner read on both sources (`owner_read`), until both are decided; then, once the
//! sources agree and the phrase holds the owner key (`address_import`), the scan's advisory reads
//! for the matched account (signer verdict, privacy pool; `accounts::advisory`) and, when a
//! Braavos verdict needs it, the latest block. Every read is optional: a failed POST answers an
//! empty body, which an owner read judges unreadable ("account lookup unavailable") and an
//! advisory read leaves unlabelled. No two `primary` requests of a lookup share an id, so a reply
//! handed in again after its round answers nothing. A lock between rounds ends the lookup. A
//! found account's proof stays in the session for a write by address (`address_import::proved`).

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use wallet_core::accounts::advisory::{self, Gathered, Read};
use wallet_core::accounts::owner_read::OwnerRead;
use wallet_core::accounts::scan::Found;
use wallet_core::Felt;

use crate::account_catalog::catalog;
use crate::address_import::{
    find_owner_key, owner_classes, record_class_hash, refusal, verdict, AddressProof, OwnerFound,
};
use crate::clock::ClockReading;
use crate::networks::{self, NetworkId};
use crate::recovery::{candidate, RecoveryCandidate};
use crate::recovery_scan::{config, keep_proof};
use crate::rpc_request::{RpcRequest, RpcResponse};
use crate::wallet::WalletCore;
use crate::{felt, CoreError};

/// One round's bodies, per source.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AddressLookupRequests {
    /// POSTed through `primary_rpc_urls`, with the host's endpoint fallback.
    pub primary: Vec<RpcRequest>,
    /// POSTed to `witness_rpc_url` only. Empty after the owner round.
    pub witness: Vec<RpcRequest>,
}

enum Stage {
    Owner {
        primary: OwnerRead,
        witness: OwnerRead,
    },
    /// The matched account and its owner key, while its advisory reads (`ids`) are out.
    Advisory {
        found: Found,
        owner: Agreed,
        ids: Vec<(u64, Read)>,
        gathered: Gathered,
        block: Option<u64>,
    },
    Done(Result<RecoveryCandidate, String>),
}

/// The owner key both sources agreed on, and when: a proof's age counts from the agreement, not
/// from the advisory rounds after it.
struct Agreed {
    owner: Felt,
    at: ClockReading,
}

/// One lookup of one pasted address on one network, bound to the session it was started in.
#[derive(uniffi::Object)]
pub struct AddressLookup {
    wallet: Arc<WalletCore>,
    network: NetworkId,
    address: Felt,
    primary_rpc_urls: Vec<String>,
    witness_rpc_url: String,
    generation: u64,
    stage: Mutex<Stage>,
}

fn refused(reason: &str) -> CoreError {
    CoreError::InvalidInput {
        reason: reason.into(),
    }
}

/// `canonicalAddress` (`account-owner-proof.ts`): any spelling `BigInt` reads, as a non-zero
/// field element.
pub(crate) fn pasted_address(text: &str) -> Option<Felt> {
    wallet_core::js::felt::canonical_felt(text).and_then(|value| felt::parse_non_zero(&value))
}

#[uniffi::export]
impl AddressLookup {
    /// Starts a lookup of `address` on `network` in the unlocked wallet's own phrase. Refuses a
    /// wallet with no phrase, an address that is not one ("invalid account address to import"),
    /// and a network with no second source ("account lookup unavailable").
    #[uniffi::constructor]
    pub fn new(
        wallet: Arc<WalletCore>,
        network: NetworkId,
        address: String,
    ) -> Result<Arc<Self>, CoreError> {
        let generation = wallet.lock_epoch.load(Ordering::SeqCst);
        let rpc_urls = wallet.with_session(false, |session| {
            if session.payload.mnemonic.is_none() {
                return Err(refused("this wallet has no recovery phrase to scan"));
            }
            let custom = session.payload.rpc_overrides.get(network.catalog_id());
            Ok(networks::with_rpc_override(network, custom.map(String::as_str)).rpc_urls)
        })?;
        let address = pasted_address(&address).ok_or_else(|| refused(refusal::INVALID))?;
        let (primary_rpc_urls, witness_rpc_url) = networks::owner_sources(network, &rpc_urls)
            .ok_or_else(|| refused(refusal::UNAVAILABLE))?;
        let read = || {
            OwnerRead::new(
                network,
                address,
                owner_classes(),
                catalog().open_zeppelin_class,
            )
        };
        Ok(Arc::new(Self {
            wallet,
            network,
            address,
            primary_rpc_urls,
            witness_rpc_url,
            generation,
            stage: Mutex::new(Stage::Owner {
                primary: read(),
                witness: read(),
            }),
        }))
    }

    /// The configured endpoints without the witness, the person's override first.
    pub fn primary_rpc_urls(&self) -> Vec<String> {
        self.primary_rpc_urls.clone()
    }

    /// The network's Foundation-direct node, asked alone.
    pub fn witness_rpc_url(&self) -> String {
        self.witness_rpc_url.clone()
    }

    /// This round's bodies; both empty once the lookup is over.
    pub fn requests(&self) -> AddressLookupRequests {
        let mut stage = self.stage();
        let (primary, witness) = match &mut *stage {
            Stage::Owner { primary, witness } => (
                primary.next_request().into_iter().collect(),
                witness.next_request().into_iter().collect(),
            ),
            Stage::Advisory {
                found, ids, block, ..
            } => {
                let pool = config(self.network)
                    .ok()
                    .and_then(|config| config.privacy_pool)
                    .unwrap_or(Felt::ZERO);
                let requests = match block {
                    Some(id) => vec![advisory::block_request(*id)],
                    None => ids
                        .iter()
                        .filter_map(|(id, read)| {
                            advisory::request(*id, *read, &found.address, &pool)
                        })
                        .collect(),
                };
                (requests, Vec::new())
            }
            Stage::Done(_) => (Vec::new(), Vec::new()),
        };
        AddressLookupRequests { primary, witness }
    }

    /// Judges this round's replies (a request with no reply counts as a failed POST). `None`
    /// while rounds remain; the account as a discovery row (`by_address`), or the extension's
    /// refusal as `InvalidInput`, once over. A lock since the lookup started ends it `Locked`.
    pub fn submit(
        &self,
        primary: Vec<RpcResponse>,
        witness: Vec<RpcResponse>,
    ) -> Result<Option<RecoveryCandidate>, CoreError> {
        self.same_session()?;
        // One hold from the pending requests to their verdict, so overlapping calls each judge
        // the round they find. A `?` below ends the lookup with the reason left here.
        let mut stage = self.stage();
        let unfinished = Stage::Done(Err(refusal::UNAVAILABLE.into()));
        let next = match std::mem::replace(&mut *stage, unfinished) {
            Stage::Owner {
                primary: mut primary_read,
                witness: mut witness_read,
            } => {
                feed(&mut primary_read, &primary)?;
                feed(&mut witness_read, &witness)?;
                match (primary_read.outcome(), witness_read.outcome()) {
                    // `Promise.all`: one unreadable source ends the proof unavailable.
                    (Some(None), _) | (_, Some(None)) => {
                        Stage::Done(Err(refusal::UNAVAILABLE.into()))
                    }
                    (Some(left), Some(right)) => match verdict(left, right) {
                        Ok(found) => self.matched(&found, primary_read.next_id())?,
                        Err(reason) => Stage::Done(Err(reason.into())),
                    },
                    _ => Stage::Owner {
                        primary: primary_read,
                        witness: witness_read,
                    },
                }
            }
            Stage::Advisory {
                found,
                owner,
                ids,
                mut gathered,
                block,
            } => self.advised(found, owner, ids, &mut gathered, block, &primary)?,
            done @ Stage::Done(_) => done,
        };
        *stage = next;
        match &*stage {
            Stage::Done(Ok(found)) => Ok(Some(found.clone())),
            Stage::Done(Err(reason)) => Err(refused(reason)),
            _ => Ok(None),
        }
    }
}

// The pending request's reply, or an empty body (a failed POST) where the host sent none.
fn feed(read: &mut OwnerRead, replies: &[RpcResponse]) -> Result<(), CoreError> {
    if let Some(request) = read.next_request() {
        read.accept_response(request.id, body(replies, request.id))?;
    }
    Ok(())
}

fn body(replies: &[RpcResponse], id: u64) -> &str {
    replies
        .iter()
        .find(|reply| reply.id == id)
        .map_or("", |reply| reply.body.as_str())
}

impl AddressLookup {
    /// Refuses once the wallet has locked since the lookup began; checked under the session
    /// hold, so a lock and unlock between `submit`'s entry and here never proves an address
    /// for another session's phrase.
    fn same_session(&self) -> Result<(), CoreError> {
        if self.wallet.lock_epoch.load(Ordering::SeqCst) == self.generation {
            Ok(())
        } else {
            Err(CoreError::Locked)
        }
    }

    fn stage(&self) -> MutexGuard<'_, Stage> {
        self.stage.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The agreed owner against this phrase's keys, then the advisory reads for the match,
    /// numbered from `first_id`, the first the primary's owner read left unused.
    fn matched(&self, owner: &OwnerFound, first_id: u64) -> Result<Stage, CoreError> {
        let at = self.wallet.now();
        let coordinate = self.wallet.with_session(false, |session| {
            self.same_session()?;
            find_owner_key(&session.payload, owner.family, &owner.owner)
        })?;
        let Some((ladder, account_index)) = coordinate else {
            return Ok(Stage::Done(Err(refusal::NO_MATCH.into())));
        };
        let found = Found {
            family: owner.family,
            ladder,
            class_hash: record_class_hash(owner)?,
            account_index,
            address: self.address,
            deployed: true,
            funded: false,
            live_class: Some(owner.class_hash),
            restriction: None,
            privacy_elsewhere: false,
            pq: None,
        };
        let config = config(self.network)?;
        let reads = advisory::reads(
            owner.family,
            &owner.class_hash,
            &config.authorizations,
            config.privacy_pool.is_some(),
        );
        let gathered = Gathered {
            live_class: Some(owner.class_hash),
            ..Gathered::default()
        };
        let ids = (first_id..).zip(reads).collect::<Vec<_>>();
        let owner = Agreed {
            owner: owner.owner,
            at,
        };
        if ids.is_empty() {
            return self.finish(found, &owner, &gathered, None);
        }
        Ok(Stage::Advisory {
            found,
            owner,
            ids,
            gathered,
            block: None,
        })
    }

    fn advised(
        &self,
        found: Found,
        owner: Agreed,
        ids: Vec<(u64, Read)>,
        gathered: &mut Gathered,
        block: Option<u64>,
        replies: &[RpcResponse],
    ) -> Result<Stage, CoreError> {
        if let Some(id) = block {
            let time = advisory::judge_block(body(replies, id), id);
            return self.finish(found, &owner, gathered, time);
        }
        for (id, read) in &ids {
            gathered
                .reads
                .insert(*read, advisory::judge_call(body(replies, *id), *id));
        }
        let config = config(self.network)?;
        let needs_block =
            advisory::needs_block(found.family, gathered, &owner.owner, &config.authorizations);
        if let Some(id) = ids.last().filter(|_| needs_block).map(|(last, _)| last + 1) {
            return Ok(Stage::Advisory {
                found,
                owner,
                ids,
                gathered: std::mem::take(gathered),
                block: Some(id),
            });
        }
        self.finish(found, &owner, gathered, None)
    }

    /// Settles the advisory verdicts and words the row, as `findAccountByAddress` returns it.
    fn finish(
        &self,
        mut found: Found,
        owner: &Agreed,
        gathered: &Gathered,
        block_time: Option<u64>,
    ) -> Result<Stage, CoreError> {
        let config = config(self.network)?;
        found.restriction = advisory::restriction(
            found.family,
            gathered,
            &owner.owner,
            block_time,
            &config.authorizations,
        );
        let network = self.network;
        let row = self.wallet.with_session(false, |session| {
            self.same_session()?;
            let payload = &session.payload;
            if let Some(pool) = config.privacy_pool {
                found.privacy_elsewhere = advisory::registered_elsewhere(gathered, || {
                    let phrase = payload.phrase().ok()?;
                    advisory::own_viewing_public_key(
                        phrase,
                        None,
                        found.ladder,
                        found.account_index,
                        network,
                        &pool,
                    )
                    .ok()
                });
            }
            let id = format!(
                "{}:{}",
                network.catalog_id(),
                felt::canonical(&found.address)
            );
            let row = candidate(&found, payload.holds(&id));
            // What a write by address re-checks (`address_import::proved`).
            keep_proof(
                &mut session.scan,
                AddressProof {
                    network,
                    address: found.address,
                    family: found.family,
                    ladder: found.ladder,
                    account_index: found.account_index,
                    class_hash: found.class_hash,
                    at: owner.at.clone(),
                },
            );
            Ok(row)
        })?;
        Ok(Stage::Done(Ok(by_address(row))))
    }
}

/// A row found by address: its own account beside any counterfactual the scan lists at the same
/// coordinate, so `recoverySelectionKey` ends with the address.
fn by_address(mut row: RecoveryCandidate) -> RecoveryCandidate {
    row.key = format!("{}:{}", row.key, row.address);
    row.by_address = true;
    row
}
