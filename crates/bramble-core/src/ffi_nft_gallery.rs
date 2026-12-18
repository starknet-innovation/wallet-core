//! The NFT gallery on mobile (`wallet.discoverNfts`, `wallet_core::nft::gallery`): one run asks
//! the discovery source, merges its candidates with the account's watched NFTs, re-proves each
//! on chain and reads metadata for watched ones only, so the apps never compose those steps
//! themselves. The host performs `http_requests` and `next_calls` (each handed out once), feeds
//! back every answer, and repeats until both are empty; then `finish`. Bound to the session it
//! started in: a lock stops new requests and voids the answer.
//!
//! One departure, failing closed: an NFT whose only art is an HTML animation is marked
//! `art_unavailable`, since no animation crosses to mobile (the extension shows its play control).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use wallet_core::history::events::ScanStep;
use wallet_core::nft::gallery::{GalleryLane, GalleryNft, GalleryRun};

use crate::ffi_nft::{NftAttribute, NftCoverage, NftError};
use crate::ffi_nft_watched::with_watched;
use crate::networks::NetworkId;
use crate::nft::{NFT_METADATA_LIMITS, NFT_POLICY};
use crate::portfolio::tokens::TokenPreferences;
use crate::portfolio::wire::{HttpOutcome, HttpRequest, RpcReply, RpcRequest};
use crate::wallet::WalletCore;

/// A watched NFT's metadata, present once its document was read.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NftDetails {
    pub description: String,
    pub external_url: String,
    pub attributes: Vec<NftAttribute>,
}

/// One NFT the account was re-proved to hold. `image` is `""`, a public `https` URL or a safe
/// image `data:` URI (an SVG drawn by an image renderer, never a web view).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NftGalleryItem {
    pub id: String,
    pub contract: String,
    pub network: NetworkId,
    pub token_id: String,
    pub name: String,
    pub collection: String,
    pub image: String,
    pub details: Option<NftDetails>,
    /// A watched NFT whose art could not be found: show the placeholder.
    pub art_unavailable: bool,
}

/// The gallery: an empty or short list is the whole answer only when `Complete`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NftGalleryView {
    pub coverage: NftCoverage,
    pub nfts: Vec<NftGalleryItem>,
}

/// An HTTP request to perform exactly as described, answered through `accept_http(key, ..)`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NftHttpCall {
    pub key: u64,
    pub request: HttpRequest,
}

/// One gallery run in flight.
#[derive(uniffi::Object)]
pub struct NftGallery {
    core: Weak<WalletCore>,
    generation: u64,
    network: NetworkId,
    /// `None` once finished.
    run: Mutex<Option<GalleryRun>>,
}

impl NftGallery {
    fn run(&self) -> MutexGuard<'_, Option<GalleryRun>> {
        self.run.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn check_session(&self) -> Result<(), NftError> {
        let core = self.core.upgrade().ok_or(NftError::Locked)?;
        if core.session_generation() != Some(self.generation) {
            return Err(NftError::Locked);
        }
        Ok(())
    }

    fn item(&self, nft: GalleryNft) -> NftGalleryItem {
        // No animation crosses: art that is only an animation is art unavailable here.
        let art_unavailable =
            nft.art_unavailable || (nft.image.is_empty() && nft.animation.is_some());
        NftGalleryItem {
            id: nft.id,
            contract: nft.contract,
            network: self.network,
            token_id: nft.token_id,
            name: nft.name,
            collection: nft.collection,
            image: nft.image,
            details: nft.details.map(|details| NftDetails {
                description: details.description,
                external_url: details.external_url,
                attributes: details.attributes,
            }),
            art_unavailable,
        }
    }
}

#[uniffi::export]
impl NftGallery {
    /// The HTTP requests to perform now (the discovery request, then metadata fetches).
    pub fn http_requests(&self) -> Vec<NftHttpCall> {
        if self.check_session().is_err() {
            return Vec::new();
        }
        let mut run = self.run();
        let Some(run) = run.as_mut() else {
            return Vec::new();
        };
        let calls = run.http_requests().into_iter();
        calls
            .map(|(key, request)| NftHttpCall { key, request })
            .collect()
    }

    /// The outcome of the request under `key`: a failed exchange is the source unavailable, or
    /// that NFT's art unavailable.
    pub fn accept_http(&self, key: u64, outcome: HttpOutcome) {
        if let Some(run) = self.run().as_mut() {
            run.accept_http(key, &outcome);
        }
    }

    /// The chain calls to send now to an endpoint of the account's network.
    pub fn next_calls(&self) -> Vec<RpcRequest> {
        if self.check_session().is_err() {
            return Vec::new();
        }
        self.run()
            .as_mut()
            .map(GalleryRun::next_calls)
            .unwrap_or_default()
    }

    /// Judges one reply. `Transport`: `restart` on the next endpoint, or, with none left,
    /// `finish` (what is unanswered then fails closed).
    pub fn accept(&self, reply: RpcReply) -> ScanStep {
        let mut run = self.run();
        run.as_mut()
            .map_or(ScanStep::Continue, |run| run.accept(&reply))
    }

    /// Replays the reads the last endpoint failed on another one.
    pub fn restart(&self) {
        if let Some(run) = self.run().as_mut() {
            run.restart();
        }
    }

    /// The gallery, once. An NFT whose re-proof is unanswered is left out and a complete list
    /// marked incomplete; a watched NFT whose metadata is unanswered shows art unavailable.
    pub fn finish(&self) -> Result<NftGalleryView, NftError> {
        self.check_session()?;
        let run = self
            .run()
            .take()
            .ok_or_else(|| NftError::refused("gallery already finished"))?;
        let gallery = run.finish();
        Ok(NftGalleryView {
            coverage: gallery.coverage,
            nfts: gallery.nfts.into_iter().map(|nft| self.item(nft)).collect(),
        })
    }
}

#[uniffi::export]
impl WalletCore {
    /// Starts `account_id`'s gallery on its network (`wallet.discoverNfts`). `account_id` is a
    /// vault account or a saved multisig (the extension's `multisigId`), whose address is then
    /// the owner every candidate is re-proved against; an id that names neither is
    /// `UnknownAccount`, before any request. `include_watched` (the extension's default) merges
    /// the account's watched NFTs in and reads their metadata; off, it lists the source's
    /// candidates the account does not watch, with no metadata.
    pub fn nft_gallery(
        self: Arc<Self>,
        account_id: String,
        tokens: Arc<TokenPreferences>,
        include_watched: bool,
    ) -> Result<Arc<NftGallery>, NftError> {
        let acting = self.activity_account_for(&account_id)?;
        let (network, owner) = (acting.network, acting.account.address);
        let source = self.discovery_source(&acting, tokens)?;
        let watched = with_watched(&self.data_dir, |nfts| nfts.gallery(network, &owner))?;
        let lane = if include_watched {
            GalleryLane::Complete
        } else {
            GalleryLane::Indexed
        };
        let run = GalleryRun::start(
            &source.input(network),
            lane,
            watched,
            &NFT_POLICY,
            &NFT_METADATA_LIMITS,
        )
        .ok_or(NftError::UnknownAccount)?;
        Ok(Arc::new(NftGallery {
            core: Arc::downgrade(&self),
            generation: acting.generation,
            network,
            run: Mutex::new(Some(run)),
        }))
    }
}
