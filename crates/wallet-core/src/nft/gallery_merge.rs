//! The gallery's candidate rules (`nft-candidates.ts`): the account's watched NFTs as
//! candidates (`watchedCandidates`), their merge after the source's (`mergeNftCandidates`), and
//! a watched NFT's metadata over its card (`enrichWatchedNft`, `withoutArt`).

use super::discovery::{NftCandidate, NftCoverage, NftDiscovery};
use super::gallery::{GalleryDetails, GalleryLane, GalleryNft};
use super::media::normalize_image_url;
use super::metadata::{NftMetadataLimits, NftTokenMetadata};
use super::{NftId, WatchedNft};
use crate::send::u256::U256;
use crate::{felt, NetworkId};

pub(super) struct Candidate {
    pub(super) nft: GalleryNft,
    pub(super) key: NftId,
    pub(super) watched: bool,
}

/// The NFTs a run re-proves, in order, each with its key and whether the account watches it:
/// the source's candidates (less watched ones in the indexed lane), then, in the complete lane,
/// watched NFTs the source did not list.
pub(super) fn candidates(
    lane: GalleryLane,
    network: NetworkId,
    watched: &[WatchedNft],
    discovery: NftDiscovery,
    limits: &NftMetadataLimits,
) -> (Vec<Candidate>, NftCoverage) {
    let mut coverage = discovery.coverage;
    let mut out = Vec::new();
    for candidate in discovery.nfts {
        let key = candidate.id;
        let nft = discovered_nft(candidate, network, limits);
        let is_watched = watched.iter().any(|stored| stored.id == nft.id);
        if lane == GalleryLane::Complete || !is_watched {
            out.push(Candidate {
                nft,
                key,
                watched: is_watched,
            });
        }
    }
    if lane == GalleryLane::Indexed {
        return (out, coverage);
    }
    for stored in watched {
        if out.iter().any(|candidate| candidate.nft.id == stored.id) {
            continue;
        }
        // Stored records can hold decimal token ids outside u256. Dropping one has the
        // same effect on coverage as a failed ownership read.
        let (Some(contract), Some(token_id)) = (
            felt::parse(&stored.contract),
            U256::from_decimal(&stored.token_id),
        ) else {
            if coverage == NftCoverage::Complete {
                coverage = NftCoverage::Incomplete;
            }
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
        out.push(Candidate {
            nft,
            key: NftId { contract, token_id },
            watched: true,
        });
    }
    (out, coverage)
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
