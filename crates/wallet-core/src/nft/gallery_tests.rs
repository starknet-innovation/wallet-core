use serde_json::{json, Value};

use super::*;
use crate::nft::TEST_POLICY;

const OWNER: &str = "0x208361e3911b1d93a704400b88e7e53a89171fce64dbb48f8479e4f44b398d9";
const LIMITS: NftMetadataLimits = NftMetadataLimits {
    uri_bytes: 32_768,
    data_uri_bytes: 32_768,
    document_bytes: 65_536,
    fetch_deadline_ms: 10_000,
    url_length: 2048,
    art_data_uri_length: 32_768,
    attributes: 32,
    text_length: 128,
    description_length: 1_024,
    attribute_value_length: 256,
    display_type_length: 64,
};

fn watched(contract: &str, token: &str, label: Option<&str>) -> WatchedNft {
    WatchedNft {
        id: format!("SN_MAIN:{contract}:{token}"),
        contract: contract.into(),
        network: NetworkId::Mainnet,
        token_id: token.into(),
        label: label.map(str::to_string),
        owner: Some(OWNER.into()),
        spam: None,
    }
}

fn start(lane: GalleryLane, indexer: bool, watched: Vec<WatchedNft>) -> GalleryRun {
    let input = DiscoveryInput {
        owner: OWNER,
        network: NetworkId::Mainnet,
        indexer_url: indexer.then_some("https://indexer.example/api"),
        nfts_shown: indexer,
        explorer_allowed: false,
    };
    GalleryRun::start(&input, lane, watched, &TEST_POLICY, &LIMITS).unwrap()
}

fn ok(body: Value) -> HttpOutcome {
    HttpOutcome {
        status: 200,
        retry_after: None,
        body: Some(body.to_string().into_bytes()),
        timed_out: false,
    }
}

/// The entrypoint and contract a call names.
fn call(request: &RpcRequest) -> (String, String) {
    let body: Value = serde_json::from_str(&request.body).unwrap();
    let call = &body["params"]["request"];
    let selector = call["entry_point_selector"].as_str().unwrap();
    let names = [
        "owner_of",
        "ownerOf",
        "balance_of",
        "balanceOf",
        "token_uri",
        "tokenURI",
        "uri",
    ];
    let name = names
        .into_iter()
        .find(|name| felt::canonical(&crate::kms::selector(name)) == selector)
        .unwrap();
    (
        name.into(),
        call["contract_address"].as_str().unwrap().into(),
    )
}

fn reply(request: &RpcRequest, answer: Value) -> RpcReply {
    let mut body = json!({ "jsonrpc": "2.0", "id": request.id });
    let key = if answer.get("code").is_some() {
        "error"
    } else {
        "result"
    };
    body[key] = answer;
    RpcReply {
        id: request.id,
        status: 200,
        body: Some(body.to_string()),
    }
}

/// Answers every call through `node` until the run asks for nothing, returning the most calls
/// in flight at once.
fn drive(run: &mut GalleryRun, node: impl Fn(&str, &str) -> Value) -> usize {
    let mut widest = 0;
    loop {
        let calls = run.next_calls();
        if calls.is_empty() {
            return widest;
        }
        widest = widest.max(calls.len());
        for request in calls {
            let (name, contract) = call(&request);
            let step = run.accept(&reply(&request, node(&name, &contract)));
            assert_eq!(step, ScanStep::Continue);
        }
    }
}

fn refused() -> Value {
    json!({ "code": 40, "message": "Contract error" })
}

/// A `ByteArray` reply holding `text` (at most 30 bytes) as its pending word.
fn byte_array(text: &str) -> Value {
    let hex: String = text.bytes().map(|b| format!("{b:02x}")).collect();
    json!(["0x0", format!("0x{hex}"), format!("{:#x}", text.len())])
}

#[test]
fn merges_reproves_and_reads_metadata_for_watched_nfts_only() {
    let watched = vec![
        watched("0xa", "1", Some("Also indexed")),
        watched("0xd", "4", Some("Sword")),
    ];
    let mut run = start(GalleryLane::Complete, true, watched);
    let [(key, request)] = run.http_requests().try_into().unwrap();
    assert!(request
        .url
        .starts_with("https://indexer.example/api/accounts/"));
    let indexed = json!([
        { "contract_address": "0xa", "token_id": "1", "name": "Indexed",
          "image_url": "http://x.example/1.png" },
        { "contract_address": "0xb", "token_id": "2" },
        { "contract_address": "0xc", "token_id": "3" },
    ]);
    run.accept_http(key, &ok(indexed));
    drive(&mut run, |name, contract| match (name, contract) {
        // `0xa` and `0xd` are held, `0xb` is someone else's, `0xc` answers nothing usable.
        ("owner_of", "0xa") => json!([OWNER]),
        ("owner_of", "0xb") => json!(["0x99"]),
        ("balance_of", "0xd") => json!(["0x2", "0x0"]),
        ("token_uri", "0xd") => byte_array("https://m.example/4.json"),
        _ => refused(),
    });
    let [(key, fetch)] = run.http_requests().try_into().unwrap();
    assert_eq!(fetch.url, "https://m.example/4.json");
    run.accept_http(key, &ok(json!({ "image": "ipfs://bafy/4.png" })));
    let gallery = run.finish();
    assert_eq!(
        gallery.coverage,
        NftCoverage::Incomplete,
        "0xc's read failed"
    );
    let shown: Vec<_> = gallery
        .nfts
        .iter()
        .map(|nft| {
            let art = (nft.image.as_str(), nft.art_unavailable);
            (nft.id.as_str(), nft.name.as_str(), art)
        })
        .collect();
    assert_eq!(
        shown,
        [
            // The source's record wins the merge, its http image dropped; watched, so read.
            ("SN_MAIN:0xa:1", "Indexed", ("", true)),
            (
                "SN_MAIN:0xd:4",
                "Sword",
                ("https://ipfs.io/ipfs/bafy/4.png", false)
            ),
        ]
    );
    assert!(gallery.nfts[0].details.is_none(), "no document was read");
    assert!(gallery.nfts[1].details.is_some());
}

#[test]
fn the_indexed_lane_leaves_watched_ids_out_and_reads_no_metadata() {
    let mut run = start(GalleryLane::Indexed, true, vec![watched("0xa", "1", None)]);
    let [(key, _)] = run.http_requests().try_into().unwrap();
    let indexed = json!([
        { "contract_address": "0xa", "token_id": "1" },
        { "contract_address": "0xb", "token_id": "2" },
    ]);
    run.accept_http(key, &ok(indexed));
    drive(&mut run, |name, _| {
        assert_eq!(name, "owner_of", "no metadata read");
        json!([OWNER])
    });
    let gallery = run.finish();
    assert_eq!(gallery.coverage, NftCoverage::Complete);
    let ids: Vec<_> = gallery.nfts.iter().map(|nft| nft.id.as_str()).collect();
    assert_eq!(ids, ["SN_MAIN:0xb:2"]);
}

#[test]
fn at_most_five_reads_run_at_once() {
    let many = (1..=12)
        .map(|t| watched("0xa", &t.to_string(), None))
        .collect();
    let mut run = start(GalleryLane::Complete, false, many);
    assert!(run.http_requests().is_empty(), "NFTs off: no source");
    let widest = drive(&mut run, |name, _| match name {
        "owner_of" => json!(["0x99"]),
        _ => refused(),
    });
    assert_eq!(widest, CONCURRENCY);
    let gallery = run.finish();
    assert_eq!(
        (gallery.coverage, gallery.nfts.len()),
        (NftCoverage::None, 0)
    );
}

#[test]
fn a_stalled_read_replays_on_restart_and_fails_closed_at_finish() {
    let mut run = start(
        GalleryLane::Complete,
        false,
        vec![watched("0xa", "1", None)],
    );
    let [request] = run.next_calls().try_into().unwrap();
    let dropped = RpcReply {
        id: request.id,
        status: 503,
        body: None,
    };
    assert_eq!(run.accept(&dropped), ScanStep::Transport);
    assert!(run.next_calls().is_empty(), "nothing until restart");
    run.restart();
    let [again] = run.next_calls().try_into().unwrap();
    assert_eq!(call(&again).0, "owner_of");
    // The host gives up before the reply: the NFT is neither shown nor ruled out.
    assert!(run.finish().nfts.is_empty());

    // An unanswered discovery is the source unavailable.
    let mut run = start(GalleryLane::Complete, true, Vec::new());
    assert_eq!(run.http_requests().len(), 1);
    assert_eq!(run.finish().coverage, NftCoverage::Unavailable);
}

#[test]
fn stalled_reads_keep_their_slots_during_endpoint_failover() {
    let many = (1..=8)
        .map(|t| watched("0xa", &t.to_string(), None))
        .collect();
    let mut run = start(GalleryLane::Complete, false, many);
    let first = run.next_calls();
    assert_eq!(first.len(), CONCURRENCY);
    for request in &first[..2] {
        assert_eq!(
            run.accept(&RpcReply {
                id: request.id,
                status: 503,
                body: None
            }),
            ScanStep::Transport
        );
    }
    assert!(
        run.next_calls().is_empty(),
        "stalled reads still occupy slots"
    );
    run.restart();
    let retries = run.next_calls();
    assert_eq!(retries.len(), 2);
    assert!(retries
        .iter()
        .all(|retry| first.iter().all(|request| request.id != retry.id)));
    assert!(
        run.next_calls().is_empty(),
        "three original requests are still waiting"
    );
}

#[test]
fn metadata_fetches_hold_slots_until_the_host_answers() {
    let many = (1..=8)
        .map(|t| watched("0xa", &t.to_string(), None))
        .collect();
    let mut run = start(GalleryLane::Complete, false, many);
    drive(&mut run, |name, _| match name {
        "owner_of" => json!([OWNER]),
        "token_uri" => byte_array("https://m.example/meta.json"),
        _ => refused(),
    });
    let requests = run.http_requests();
    assert_eq!(requests.len(), CONCURRENCY);
    assert!(run.next_calls().is_empty());
    run.accept_http(requests[0].0, &ok(json!({ "name": "Read" })));
    assert_eq!(run.next_calls().len(), 1);
}

#[test]
fn an_unparseable_stored_watch_downgrades_complete_coverage() {
    let legacy = watched("0xa", &"9".repeat(78), None);
    assert!(WatchedNft::from_json(&legacy.to_json()).is_some());
    let mut run = start(GalleryLane::Complete, true, vec![legacy]);
    let [(key, _)] = run.http_requests().try_into().unwrap();
    run.accept_http(key, &ok(json!([])));
    assert!(run.next_calls().is_empty());
    let gallery = run.finish();
    assert_eq!(gallery.coverage, NftCoverage::Incomplete);
    assert!(gallery.nfts.is_empty());
}
