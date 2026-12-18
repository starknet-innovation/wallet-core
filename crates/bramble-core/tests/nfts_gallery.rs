//! The NFT gallery through mobile's export (`WalletCore::nft_gallery`), against every `discover`
//! case the extension's own `wallet.discoverNfts` recorded (`fixtures/extension-nfts.jsonl`):
//! the source, the merge with watched NFTs, each re-proof, metadata for watched ones only, and
//! the coverage, compared with the extension's reply field for field. The host's work is the
//! test's: it answers each request from the case's recorded exchanges.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::nfts_export::{answer, outcome, prefs};
use crate::send_support::*;

use bramble_core::{NetworkId, NftCoverage, NftGalleryView};
use serde_json::{json, Value};

fn discover_cases() -> Vec<Value> {
    let cases: Vec<Value> = include_str!("fixtures/extension-nfts.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|case| case["block"] == "discover")
        .collect();
    assert_eq!(cases.len(), 9, "discover lines");
    cases
}

/// The view in the extension's reply shape.
fn reply(view: NftGalleryView) -> Value {
    let coverage = match view.coverage {
        NftCoverage::Complete => "complete",
        NftCoverage::Incomplete => "incomplete",
        NftCoverage::None => "none",
        NftCoverage::Unavailable => "unavailable",
    };
    let nfts: Vec<Value> = view
        .nfts
        .into_iter()
        .map(|nft| {
            let mut out = json!({
                "collection": nft.collection, "contract": nft.contract, "id": nft.id,
                "image": nft.image, "name": nft.name, "networkId": nft.network.catalog_id(),
                "tokenId": nft.token_id,
            });
            if nft.art_unavailable {
                out["artUnavailable"] = json!(true);
            }
            if let Some(details) = nft.details {
                let attributes: Vec<Value> = details
                    .attributes
                    .into_iter()
                    .map(|a| {
                        let mut out = json!({ "traitType": a.trait_type, "value": a.value });
                        if let Some(display) = a.display_type {
                            out["displayType"] = json!(display);
                        }
                        out
                    })
                    .collect();
                out["attributes"] = json!(attributes);
                out["description"] = json!(details.description);
                out["externalUrl"] = json!(details.external_url);
            }
            out
        })
        .collect();
    json!({ "coverage": coverage, "nfts": nfts, "ok": true })
}

#[test]
fn every_discover_case_through_the_gallery_export() {
    for case in discover_cases() {
        let name = case["name"].as_str().unwrap();
        let (dir, core) = wallet();
        let account = oz_id(&core, NetworkId::Mainnet, 0);
        assert_eq!(account, case["account"]["id"].as_str().unwrap(), "{name}");

        // The preferences the case ran under: its watch list, and the switch or indexer its
        // name and requests record.
        let mut document = json!({ "nfts": case["watched"] });
        if name.starts_with("NFTs turned off") {
            document["collectiblesPreview"] = json!(false);
        }
        let http = case["http"].as_array().unwrap();
        if let Some(indexer) = http
            .iter()
            .filter_map(|e| e["request"]["url"].as_str()?.split_once("/accounts/"))
            .map(|(base, _)| base)
            .next()
        {
            document["nftIndexerUrl"] = json!(indexer);
        }
        std::fs::write(dir.path().join("nfts.v1.json"), document.to_string()).unwrap();

        if name == "locked" {
            core.lock();
            let refusal = core
                .clone()
                .nft_gallery(account, prefs(), true)
                .err()
                .unwrap();
            // Departure in wording only: mobile's lock sentence is every export's.
            assert_eq!(case["reply"]["error"], json!("wallet locked"));
            assert_eq!(refusal.to_string(), "wallet is locked");
            continue;
        }

        let include_watched = case["message"]["includeWatched"] != json!(false);
        let gallery = core
            .clone()
            .nft_gallery(account, prefs(), include_watched)
            .unwrap();
        let mut sent_http = 0;
        loop {
            let requests = gallery.http_requests();
            let calls = gallery.next_calls();
            if requests.is_empty() && calls.is_empty() {
                break;
            }
            for call in requests {
                let recorded = http
                    .iter()
                    .find(|e| e["request"]["url"] == json!(call.request.url))
                    .unwrap_or_else(|| panic!("{name}: no recorded {}", call.request.url));
                gallery.accept_http(call.key, outcome(&recorded["reply"]));
                sent_http += 1;
            }
            for request in calls {
                let step = gallery.accept(answer(&case["exchanges"], &request));
                assert_eq!(step, bramble_core::ScanStep::Continue, "{name}");
            }
        }
        assert_eq!(sent_http, http.len(), "{name}: the same requests");
        assert_eq!(reply(gallery.finish().unwrap()), case["reply"], "{name}");
    }
}

#[test]
fn a_lock_voids_a_running_gallery() {
    let (dir, core) = wallet();
    std::fs::write(
        dir.path().join("nfts.v1.json"),
        json!({ "nftIndexerUrl": "https://indexer.example/api" }).to_string(),
    )
    .unwrap();
    let account = oz_id(&core, NetworkId::Mainnet, 0);
    let gallery = core.clone().nft_gallery(account, prefs(), true).unwrap();
    core.lock();
    core.unlock(PASSWORD.into()).unwrap();
    assert!(gallery.http_requests().is_empty());
    assert!(gallery.next_calls().is_empty());
    assert_eq!(
        gallery.finish().err().unwrap().to_string(),
        "wallet is locked"
    );
}

/// A saved multisig's gallery (the extension's `multisigId`): discovery asks for the multisig's
/// address, never the signer's (`scopes shared-account discovery to a watched multisig address`).
#[test]
fn a_saved_multisig_gallery_asks_for_the_multisig_address() {
    let wallet =
        crate::multisig_tx_support::wallet(&crate::multisig_support::fixture()["networks"][0]);
    std::fs::write(
        wallet.dir.path().join("nfts.v1.json"),
        json!({ "nftIndexerUrl": "https://indexer.example/api" }).to_string(),
    )
    .unwrap();
    let gallery = wallet
        .core
        .clone()
        .nft_gallery(wallet.multisig_id(), prefs(), true)
        .unwrap();
    let requests = gallery.http_requests();
    assert_eq!(requests.len(), 1);
    let url = &requests[0].request.url;
    let (_, owner) = url.split_once("/accounts/").unwrap();
    let owner = owner.split(['/', '?']).next().unwrap();
    let digits = |a: &str| {
        a.trim_start_matches("0x")
            .trim_start_matches('0')
            .to_lowercase()
    };
    assert_eq!(digits(owner), digits(&wallet.address()), "{url}");
}

/// An id naming neither a vault account nor a saved multisig is refused before any request
/// (`rejects discovery for an unwatched shared account`).
#[test]
fn an_unknown_multisig_gallery_is_refused() {
    let (_dir, core) = wallet();
    let refusal = core
        .nft_gallery("SN_MAIN:0x999".into(), prefs(), true)
        .err()
        .unwrap();
    assert!(
        matches!(refusal, bramble_core::NftError::UnknownAccount),
        "{refusal}"
    );
}
