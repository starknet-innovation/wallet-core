//! The NFT gallery (`wallet.discoverNfts`: `handleDiscoverNfts` in `nft-ops.ts`, over
//! `nft-candidates.ts`), sans-IO. One run asks the discovery source, merges its candidates with
//! the account's watched NFTs (`mergeNftCandidates`: the source's first, then watched ones it did
//! not list), re-proves every one on chain and keeps, in order, only what the account holds, then
//! reads metadata for watched NFTs only (`enrichWatchedNfts`): an unsolicited candidate never
//! triggers an attacker-chosen read. A re-proof that fails neither shows nor rules out its NFT,
//! so a list the source called complete becomes incomplete.
//!
//! The host drives it: `http_requests` / `accept_http` for the discovery request and metadata
//! fetches, `next_calls` / `accept` / `restart` for the chain reads, until both ask for nothing;
//! then `finish`. Whatever is still unanswered at `finish` fails closed: an ownership read as a
//! failed re-proof, a metadata read as "art unavailable". Like the extension, the wallet bounds
//! fan-out: at most `CONCURRENCY` items are being checked or enriched at once.

use super::discovery::{
    DiscoveryInput, DiscoveryStart, NftCoverage, NftDiscovery, PendingDiscovery,
};
use super::gallery_merge::{candidates, enrich, Candidate};
use super::media::NftAnimation;
use super::metadata::{
    metadata_fetch_judge, resolve_metadata_uri, MetadataSource, NftAttribute, NftMetadataLimits,
};
use super::reproof::OwnershipRead;
use super::token_uri::TokenUriRead;
use super::{NftId, NftPolicy, ReadStep, WatchedNft};
use crate::history::events::ScanStep;
use crate::portfolio::wire::{HttpOutcome, HttpRequest, RpcReply, RpcRequest};
use crate::{felt, Felt, NetworkId};

/// `OWNER_CHECK_CONCURRENCY` and `METADATA_CONCURRENCY`.
const CONCURRENCY: usize = 5;
/// `accept_http`'s key for the discovery request; a metadata fetch is its NFT's index plus one.
const DISCOVERY_KEY: u64 = 0;

/// Which list the run builds (`includeWatched`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GalleryLane {
    /// Discovered and watched NFTs, with metadata for the watched ones (the default).
    Complete,
    /// The source's candidates alone, less any the account watches, with no metadata.
    Indexed,
}

/// A watched NFT's metadata fields, present once its document was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GalleryDetails {
    pub description: String,
    pub external_url: String,
    pub attributes: Vec<NftAttribute>,
}

/// One NFT the account was re-proved to hold (`DiscoveredNft` as the reply carries it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GalleryNft {
    /// `nftId`; a watched NFT's id, contract and token id are spelled as stored.
    pub id: String,
    pub contract: String,
    pub token_id: String,
    pub name: String,
    pub collection: String,
    /// `""`, a public `https` URL or a safe image `data:` URI.
    pub image: String,
    /// See `NftAnimation`: never rendered outside an isolated sandbox.
    pub animation: Option<NftAnimation>,
    pub details: Option<GalleryDetails>,
    /// A watched NFT whose art the wallet could not find, with no image or animation instead.
    pub art_unavailable: bool,
}

/// One run's NFTs and what the source could say about them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gallery {
    pub coverage: NftCoverage,
    pub nfts: Vec<GalleryNft>,
}

enum Read {
    Owner(OwnershipRead),
    Uri(TokenUriRead),
}

impl Read {
    fn start(&mut self, id: u64) -> RpcRequest {
        match self {
            Self::Owner(read) => read.start(id),
            Self::Uri(read) => read.start(id),
        }
    }
}

enum Dispatch {
    Ready(RpcRequest),
    Waiting(u64),
    /// The endpoint failed: replay on the next one at `restart`.
    Stalled,
}

impl Dispatch {
    fn send(&mut self) -> Option<RpcRequest> {
        let Self::Ready(request) = self else {
            return None;
        };
        let waiting = Self::Waiting(request.id);
        match std::mem::replace(self, waiting) {
            Self::Ready(request) => Some(request),
            _ => None,
        }
    }
}

enum Stage {
    /// Waiting its turn for a chain read.
    Queued,
    Reading {
        read: Read,
        dispatch: Dispatch,
    },
    Fetch {
        outgoing: Option<HttpRequest>,
    },
    Kept,
    /// Not held, or (`faulted`) the re-proof failed.
    Dropped {
        faulted: bool,
    },
}

struct Item {
    nft: GalleryNft,
    key: NftId,
    watched: bool,
    stage: Stage,
}

/// What one reply moved a read to.
enum Next {
    Asked(RpcRequest),
    Stalled,
    OwnerFailed,
    Held(bool),
    UriFailed,
    Uri(String),
}

enum Phase {
    Discovering {
        pending: PendingDiscovery,
        request: Option<HttpRequest>,
    },
    Reading(NftCoverage),
}

/// One gallery run in flight.
pub struct GalleryRun {
    lane: GalleryLane,
    owner: Felt,
    network: NetworkId,
    watched: Vec<WatchedNft>,
    limits: NftMetadataLimits,
    phase: Phase,
    items: Vec<Item>,
    next_id: u64,
}

impl GalleryRun {
    /// Starts a run for `input.owner` (the account or watched multisig). `watched` is that
    /// owner's gallery candidates (`WatchedNfts::gallery`: its network, not spam-hidden).
    pub fn start(
        input: &DiscoveryInput<'_>,
        lane: GalleryLane,
        watched: Vec<WatchedNft>,
        policy: &NftPolicy,
        limits: &NftMetadataLimits,
    ) -> Option<Self> {
        let owner = felt::parse_non_zero(input.owner)?;
        let mut run = Self {
            lane,
            owner,
            network: input.network,
            watched,
            limits: *limits,
            phase: Phase::Reading(NftCoverage::None),
            items: Vec::new(),
            next_id: 1,
        };
        match PendingDiscovery::start(input, policy) {
            DiscoveryStart::Settled(discovery) => run.merge(discovery),
            DiscoveryStart::Send(pending, request) => {
                run.phase = Phase::Discovering {
                    pending,
                    request: Some(request),
                }
            }
        }
        Some(run)
    }

    /// The HTTP requests to perform now, each once, under the key `accept_http` takes.
    pub fn http_requests(&mut self) -> Vec<(u64, HttpRequest)> {
        if let Phase::Discovering { request, .. } = &mut self.phase {
            return request
                .take()
                .map(|r| (DISCOVERY_KEY, r))
                .into_iter()
                .collect();
        }
        let items = self.items.iter_mut().enumerate();
        items
            .filter_map(|(index, item)| match &mut item.stage {
                Stage::Fetch { outgoing } => outgoing.take().map(|r| (index as u64 + 1, r)),
                _ => None,
            })
            .collect()
    }

    /// Judges the outcome of the request under `key`; an unknown key changes nothing.
    pub fn accept_http(&mut self, key: u64, outcome: &HttpOutcome) {
        if key == DISCOVERY_KEY {
            if let Phase::Discovering {
                pending,
                request: None,
            } = &self.phase
            {
                let discovery = pending.clone().judge(outcome);
                self.merge(discovery);
            }
            return;
        }
        let limits = self.limits;
        let Some(item) = usize::try_from(key - 1)
            .ok()
            .and_then(|i| self.items.get_mut(i))
        else {
            return;
        };
        if matches!(item.stage, Stage::Fetch { outgoing: None }) {
            enrich(&mut item.nft, metadata_fetch_judge(outcome, &limits));
            item.stage = Stage::Kept;
        }
    }

    /// The chain calls to send now, to an endpoint of the owner's network.
    pub fn next_calls(&mut self) -> Vec<RpcRequest> {
        let mut active = self
            .items
            .iter()
            .filter(|item| matches!(item.stage, Stage::Reading { .. } | Stage::Fetch { .. }))
            .count();
        for index in 0..self.items.len() {
            if active >= CONCURRENCY {
                break;
            }
            if matches!(self.items[index].stage, Stage::Queued) {
                let key = self.items[index].key;
                match OwnershipRead::new(key.contract, self.owner, key.token_id) {
                    Ok(read) => {
                        self.begin(index, Read::Owner(read));
                        active += 1;
                    }
                    Err(_) => self.items[index].stage = Stage::Dropped { faulted: true },
                }
            }
        }
        self.items
            .iter_mut()
            .filter_map(|item| match &mut item.stage {
                Stage::Reading { dispatch, .. } => dispatch.send(),
                _ => None,
            })
            .collect()
    }

    /// Judges one reply. `Transport`: `restart` on the next endpoint, or, with none left,
    /// `finish` (the stalled reads then fail closed).
    pub fn accept(&mut self, reply: &RpcReply) -> ScanStep {
        let Some(index) = self.items.iter().position(
            |item| matches!(item.stage, Stage::Reading { dispatch: Dispatch::Waiting(id), .. } if id == reply.id),
        ) else {
            return ScanStep::Continue;
        };
        let next_id = self.take_id();
        let Stage::Reading { read, dispatch } = &mut self.items[index].stage else {
            return ScanStep::Continue;
        };
        let next = match read {
            Read::Owner(read) => match read.judge(reply, next_id) {
                ReadStep::Request(request) => Next::Asked(request),
                ReadStep::Transport => Next::Stalled,
                ReadStep::Failed => Next::OwnerFailed,
                ReadStep::Done(ownership) => Next::Held(ownership.owned().is_some()),
            },
            Read::Uri(read) => match read.judge(reply, next_id) {
                ReadStep::Request(request) => Next::Asked(request),
                ReadStep::Transport => Next::Stalled,
                ReadStep::Failed => Next::UriFailed,
                ReadStep::Done(uri) => Next::Uri(uri),
            },
        };
        match next {
            Next::Asked(request) => *dispatch = Dispatch::Ready(request),
            Next::Stalled => {
                *dispatch = Dispatch::Stalled;
                return ScanStep::Transport;
            }
            Next::OwnerFailed => self.items[index].stage = Stage::Dropped { faulted: true },
            Next::Held(true) => self.owned(index),
            Next::Held(false) => self.items[index].stage = Stage::Dropped { faulted: false },
            Next::UriFailed => self.no_metadata(index),
            Next::Uri(uri) => self.resolved(index, &uri),
        }
        ScanStep::Continue
    }

    /// Replays every read the last endpoint failed, from its first entrypoint.
    pub fn restart(&mut self) {
        for item in &mut self.items {
            if let Stage::Reading {
                read,
                dispatch: dispatch @ Dispatch::Stalled,
            } = &mut item.stage
            {
                *dispatch = Dispatch::Ready(read.start(self.next_id));
                self.next_id += 1;
            }
        }
    }

    /// The run's answer. Anything unanswered fails closed (see the module docs).
    pub fn finish(mut self) -> Gallery {
        if matches!(self.phase, Phase::Discovering { .. }) {
            self.merge(NftDiscovery::empty(NftCoverage::Unavailable));
        }
        let mut coverage = match self.phase {
            Phase::Reading(coverage) => coverage,
            Phase::Discovering { .. } => NftCoverage::Unavailable,
        };
        let mut faulted = false;
        let mut nfts = Vec::new();
        for mut item in self.items {
            match item.stage {
                Stage::Queued
                | Stage::Dropped { faulted: true }
                | Stage::Reading {
                    read: Read::Owner(_),
                    ..
                } => faulted = true,
                Stage::Dropped { faulted: false } => {}
                Stage::Kept => nfts.push(item.nft),
                Stage::Reading { .. } | Stage::Fetch { .. } => {
                    enrich(&mut item.nft, None);
                    nfts.push(item.nft);
                }
            }
        }
        if faulted && coverage == NftCoverage::Complete {
            coverage = NftCoverage::Incomplete;
        }
        Gallery { coverage, nfts }
    }

    fn take_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id - 1
    }

    fn begin(&mut self, index: usize, mut read: Read) {
        let id = self.take_id();
        let request = read.start(id);
        self.items[index].stage = Stage::Reading {
            read,
            dispatch: Dispatch::Ready(request),
        };
    }

    // Held: a watched NFT in the complete lane reads its metadata next.
    fn owned(&mut self, index: usize) {
        let item = &self.items[index];
        if !item.watched || self.lane != GalleryLane::Complete {
            self.items[index].stage = Stage::Kept;
            return;
        }
        match TokenUriRead::new(item.key.contract, item.key.token_id, self.limits.uri_bytes) {
            Ok(read) => self.begin(index, Read::Uri(read)),
            Err(_) => self.no_metadata(index),
        }
    }

    fn no_metadata(&mut self, index: usize) {
        enrich(&mut self.items[index].nft, None);
        self.items[index].stage = Stage::Kept;
    }

    fn resolved(&mut self, index: usize, uri: &str) {
        match resolve_metadata_uri(uri, &self.limits) {
            MetadataSource::Resolved(metadata) => {
                enrich(&mut self.items[index].nft, metadata);
                self.items[index].stage = Stage::Kept;
            }
            MetadataSource::Fetch(request) => {
                self.items[index].stage = Stage::Fetch {
                    outgoing: Some(request),
                }
            }
        }
    }

    // `mergeNftCandidates`, or in the indexed lane the source's candidates less watched ones.
    fn merge(&mut self, discovery: NftDiscovery) {
        let (candidates, coverage) = candidates(
            self.lane,
            self.network,
            &self.watched,
            discovery,
            &self.limits,
        );
        self.items = candidates
            .into_iter()
            .map(|Candidate { nft, key, watched }| Item {
                nft,
                key,
                watched,
                stage: Stage::Queued,
            })
            .collect();
        self.phase = Phase::Reading(coverage);
    }
}

#[cfg(test)]
#[path = "gallery_tests.rs"]
mod tests;
