//! A site's collectible watch. The queue holds the request and its read until settlement, so
//! expiry, eviction and withdrawal also drop any proof in progress.

use std::sync::atomic::Ordering;

use wallet_core::dapp::ApprovalId;
use wallet_core::js::felt::address_text;
use wallet_core::js::json::JsValue;
use wallet_core::nft::reproof::OwnershipRead;
use wallet_core::nft::transfer::parse_token_id;
use wallet_core::nft::{NftStandard, NftTarget, ReadStep};
use wallet_core::Felt;

use crate::dapp_cards::DappCard;
use crate::dapp_chain::refused;
use crate::dapp_session::{result, settled, Card, DappSession, DappSettled, State};
use crate::felt;
use crate::ffi_nft_watched::with_watched;
use crate::networks::NetworkId;
use crate::portfolio::wire::{RpcReply, RpcRequest};
use crate::wallet::{guard, Session};

pub(crate) struct WatchNftCard {
    target: NftTarget,
    standard: NftStandard,
    read: Option<Box<PendingOwnership>>,
}

struct PendingOwnership {
    read: OwnershipRead,
    account_id: String,
    owner: Felt,
    generation: u64,
    request_id: u64,
}

enum OwnershipProgress {
    Read {
        request: RpcRequest,
        next_endpoint: bool,
    },
    Stored,
    Refused,
}

/// What an approved NFT watch needs from the host, or the pages' final replies.
#[derive(Debug, PartialEq, Eq, uniffi::Enum)]
pub enum DappWatchNftStep {
    /// POST this request on `network`. `next_endpoint` restarts the read on the next endpoint.
    /// Otherwise, use the current endpoint, starting with the person's RPC override if set.
    Read {
        network: NetworkId,
        request: RpcRequest,
        next_endpoint: bool,
    },
    /// The approval is complete. Deliver each reply to its page.
    Settled { settled: Vec<DappSettled> },
    /// A stale or duplicate call. Any outstanding request keeps running.
    Ignored,
}

impl WatchNftCard {
    pub(crate) fn new(
        contract: Felt,
        network: NetworkId,
        token_id: &str,
        standard: NftStandard,
    ) -> Option<Self> {
        Some(Self {
            target: NftTarget {
                contract,
                network,
                token_id: parse_token_id(token_id)?,
                label: None,
            },
            standard,
            read: None,
        })
    }

    pub(crate) fn dedupe(&self) -> String {
        format!(
            "watch-nft:{}:{}:{}",
            self.target.network.catalog_id(),
            felt::canonical(&self.target.contract),
            self.target.token_id.to_decimal()
        )
    }

    pub(crate) fn review(&self) -> Option<DappCard> {
        self.read.is_none().then(|| DappCard::WatchNft {
            contract: address_text(&felt::canonical(&self.target.contract)),
            network: self.target.network,
            token_id: self.target.token_id.to_decimal(),
            standard: self.standard,
        })
    }
}

fn active_owner(session: &Session, reviewed: &str, network: NetworkId) -> Option<Felt> {
    let payload = &session.payload;
    let id = payload
        .active_account_id
        .as_deref()
        .filter(|id| *id == reviewed)?;
    let record = payload
        .record(id)
        .filter(|record| record.network() == network)?;
    felt::parse_non_zero(&record.address)
}

fn finish(state: &mut State, id: &ApprovalId, now: u64, watched: bool) -> DappWatchNftStep {
    state.queue.claim(id, now);
    let waiters = state.waiters.remove(id.as_str()).unwrap_or_default();
    DappWatchNftStep::Settled {
        settled: settled(waiters, |_| {
            if watched {
                result(&JsValue::Bool(true))
            } else {
                refused()
            }
        }),
    }
}

#[uniffi::export]
impl DappSession {
    /// Approves the NFT card for the active account the person saw. Starts an ownership read
    /// when the wallet is unlocked, the account matches, and NFTs are enabled. Does not renew.
    pub fn approve_watch_nft(
        &self,
        approval_id: String,
        reviewed_account_id: String,
        now_ms: f64,
    ) -> DappWatchNftStep {
        let mut state = guard(&self.state);
        let now = self.wallet.now().monotonic_ms;
        let id = ApprovalId::from_echo(&approval_id);
        let Some((origin, Card::WatchNft(card))) = state.queue.payload_mut(&id, now) else {
            return DappWatchNftStep::Ignored;
        };
        if card.read.is_some() {
            return DappWatchNftStep::Ignored;
        }
        self.record_seen(origin, now_ms);
        if self.blocked(origin) {
            return finish(&mut state, &id, now, false);
        }
        let network = card.target.network;
        let pending = self.wallet.with_session(false, |session| {
            let Some(owner) = active_owner(session, &reviewed_account_id, network) else {
                return Ok(None);
            };
            if !with_watched(self.wallet.data_dir(), |nfts| nfts.shown())? {
                return Ok(None);
            }
            let read = OwnershipRead::new(card.target.contract, owner, card.target.token_id)?;
            Ok(Some(PendingOwnership {
                read,
                account_id: reviewed_account_id,
                owner,
                generation: self.wallet.lock_epoch.load(Ordering::SeqCst),
                request_id: 1,
            }))
        });
        let Ok(Some(mut pending)) = pending else {
            return finish(&mut state, &id, now, false);
        };
        let request = pending.read.start(pending.request_id);
        card.read = Some(Box::new(pending));
        DappWatchNftStep::Read {
            network,
            request,
            next_endpoint: false,
        }
    }

    /// Answers the current ownership call. Set `has_next_endpoint` if the host has another
    /// configured endpoint to try after a transport failure. Does not renew the wallet session.
    pub fn answer_watch_nft_read(
        &self,
        approval_id: String,
        reply: RpcReply,
        has_next_endpoint: bool,
    ) -> DappWatchNftStep {
        // Keep the queue held through the write and settlement so a withdrawal, expiry or
        // eviction cannot invalidate an approval between checking it and writing the watch.
        let mut state = guard(&self.state);
        let now = self.wallet.now().monotonic_ms;
        let id = ApprovalId::from_echo(&approval_id);
        let Some((origin, Card::WatchNft(card))) = state.queue.payload_mut(&id, now) else {
            return DappWatchNftStep::Ignored;
        };
        let Some(pending) = card
            .read
            .as_mut()
            .filter(|read| read.request_id == reply.id)
        else {
            return DappWatchNftStep::Ignored;
        };
        if self.blocked(origin) {
            return finish(&mut state, &id, now, false);
        }
        let network = card.target.network;
        let outcome = self.wallet.with_session(false, |session| {
            if pending.generation != self.wallet.lock_epoch.load(Ordering::SeqCst)
                || active_owner(session, &pending.account_id, network) != Some(pending.owner)
            {
                return Ok(OwnershipProgress::Refused);
            }
            let next_id = pending.request_id + 1;
            let (request, next_endpoint) = match pending.read.judge(&reply, next_id) {
                ReadStep::Request(request) => (request, false),
                ReadStep::Transport if has_next_endpoint => (pending.read.start(next_id), true),
                ReadStep::Done(ownership) if ownership.owned().is_some() => {
                    with_watched(self.wallet.data_dir(), |nfts| {
                        nfts.watch_from_site(&card.target, network, &pending.owner, true)
                    })?;
                    return Ok(OwnershipProgress::Stored);
                }
                _ => return Ok(OwnershipProgress::Refused),
            };
            pending.request_id = next_id;
            Ok(OwnershipProgress::Read {
                request,
                next_endpoint,
            })
        });
        match outcome {
            Ok(OwnershipProgress::Read {
                request,
                next_endpoint,
            }) => DappWatchNftStep::Read {
                network,
                request,
                next_endpoint,
            },
            done => finish(
                &mut state,
                &id,
                now,
                matches!(done, Ok(OwnershipProgress::Stored)),
            ),
        }
    }
}
