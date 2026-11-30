//! The gallery's candidate rules (`nft-candidates.ts`): the account's watched NFTs as
//! candidates (`watchedCandidates`), their merge after the source's (`mergeNftCandidates`), and
//! a watched NFT's metadata over its card (`enrichWatchedNft`, `withoutArt`).

use super::discovery::NftCandidate;
use super::gallery::{GalleryDetails, GalleryLane, GalleryNft};
use super::media::normalize_image_url;
use super::metadata::{NftMetadataLimits, NftTokenMetadata};
use super::{NftId, WatchedNft};
use crate::send::u256::U256;
use crate::{felt, NetworkId};

/// The NFTs a run re-proves, in order, each with its key and whether the account watches it:
/// the source's candidates (less watched ones in the indexed lane), then, in the complete lane,
/// watched NFTs the source did not list.
pub(super) fn candidates(
    lane: GalleryLane,
    network: NetworkId,
    watched: &[WatchedNft],
    discovered: Vec<NftCandidate>,
    limits: &NftMetadataLimits,
) -> Vec<(GalleryNft, NftId, bool)> {
    let mut out: Vec<(GalleryNft, NftId, bool)> = Vec::new();
    for candidate in discovered {
        let key = candidate.id;
        let nft = discovered_nft(candidate, network, limits);
        let is_watched = watched.iter().any(|stored| stored.id == nft.id);
        if lane == GalleryLane::Complete || !is_watched {
            out.push((nft, key, is_watched));
        }
    }
    if lane == GalleryLane::Indexed {
        return out;
    }
    for stored in watched {
        if out.iter().any(|(nft, _, _)| nft.id == stored.id) {
            continue;
        }
        // `isWatchedNft` held both on read; a record that does not parse is left out rather
        // than shown unproven.
        let (Some(contract), Some(token_id)) = (
            felt::parse(&stored.contract),
            U256::from_decimal(&stored.token_id),
        ) else {
            continue;
        };
        let nft = GalleryNft {
            id: stored.id.clone(),
            contract: stored.contract.clone(),
            token_id: stored.token_id.clone(),
            name: stored.label.clone().unwrap_or_default(),
            collection: String::new(),
            image: String::new(),
            animation: None,
            details: None,
            art_unavailable: false,
        };
        out.push((nft, NftId { contract, token_id }, true));
    }
    out
}

// `normalizeIndexerNft`'s output: the image through the metadata image rule.
fn discovered_nft(
    candidate: NftCandidate,
    network: NetworkId,
    limits: &NftMetadataLimits,
) -> GalleryNft {
    let contract = felt::canonical(&candidate.id.contract);
    let token_id = candidate.id.token_id.to_decimal();
    GalleryNft {
        id: format!("{}:{contract}:{token_id}", network.catalog_id()),
        contract,
        token_id,
        name: candidate.name,
        collection: candidate.collection,
        image: normalize_image_url(
            &candidate.image,
            limits.url_length,
            limits.art_data_uri_length,
        ),
        animation: None,
        details: None,
        art_unavailable: false,
    }
}

/// `enrichWatchedNft`, then `withoutArt`: `None` is a document the wallet could not read.
pub(super) fn enrich(nft: &mut GalleryNft, metadata: Option<NftTokenMetadata>) {
    if let Some(metadata) = metadata {
        if metadata.animation.is_some() {
            nft.animation = metadata.animation;
        }
        if !metadata.collection.is_empty() {
            nft.collection = metadata.collection;
        }
        if !metadata.image.is_empty() {
            nft.image = metadata.image;
        }
        if !metadata.name.is_empty() {
            nft.name = metadata.name;
        }
        nft.details = Some(GalleryDetails {
            description: metadata.description,
            external_url: metadata.external_url,
            attributes: metadata.attributes,
        });
    }
    nft.art_unavailable = nft.image.is_empty() && nft.animation.is_none();
}
