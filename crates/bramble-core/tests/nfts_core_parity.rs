//! P17's sans-IO pieces against the extension's own code (`fixtures/extension-nfts.jsonl`): every
//! line of the `indexer`, `starkscan`, `ownership`, `tokenUri`, `metadata`, `image` and `calls`
//! blocks. Each case's requests must be the ones the extension sent, in order, and its result the
//! one the extension returned. The host's half of the wire contract is the test's: a transport
//! failure, a refused redirect and a body past the request's budget each reach the core as an
//! outcome with no body, as `HttpOutcome` documents.

use bramble_core::catalogs::networks::catalogs;
use bramble_core::nft::{NFT_METADATA_LIMITS, NFT_POLICY};
use serde_json::{json, Value};
use starknet_wallet_core::nft::discovery::{
    DiscoveryInput, DiscoveryStart, NftCoverage, NftDiscovery, PendingDiscovery,
};
use starknet_wallet_core::nft::media::{
    normalize_animation_uri, normalize_https_url, normalize_image_url, NftAnimation,
};
use starknet_wallet_core::nft::metadata::{
    metadata_fetch_judge, resolve_metadata_uri, MetadataSource, NftTokenMetadata,
};
use starknet_wallet_core::nft::reproof::OwnershipRead;
use starknet_wallet_core::nft::token_uri::TokenUriRead;
use starknet_wallet_core::nft::transfer::{parse_token_id, transfer_call};
use starknet_wallet_core::nft::{NftPolicy, NftStandard, ReadStep};
use starknet_wallet_core::portfolio::tokens::TokenPreferences;
use starknet_wallet_core::portfolio::wire::{
    HttpMethod, HttpOutcome, HttpRequest, RpcReply, RpcRequest,
};
use starknet_wallet_core::{felt, Error, Felt, NetworkId};

/// Every line of `block`; `count` keeps a regenerated fixture from shrinking what is checked.
fn cases(block: &str, count: usize) -> Vec<Value> {
    let found: Vec<Value> = include_str!("fixtures/extension-nfts.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|case| case["block"] == block)
        .collect();
    assert_eq!(found.len(), count, "{block} lines");
    found
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn network(id: &Value) -> NetworkId {
    NetworkId::from_catalog_id(text(id)).unwrap()
}

/// The host's outcome for `reply` to `request` (`fetchBoundedJson` over the wire contract).
fn outcome(request: &HttpRequest, reply: &Value) -> HttpOutcome {
    let none = |status| HttpOutcome {
        status,
        retry_after: None,
        body: None,
        timed_out: false,
    };
    if reply == "transport" {
        return none(0);
    }
    let status = reply["status"].as_u64().map_or(200, |s| s as u16);
    let declared = reply["headers"]["content-length"]
        .as_str()
        .map(|n| n.parse::<u64>().unwrap());
    let redirected = reply["url"].as_str().is_some_and(|url| url != request.url);
    let body = match &reply["body"] {
        Value::String(raw) if reply["raw"] == true => raw.clone().into_bytes(),
        body => body.to_string().into_bytes(),
    };
    if redirected
        || declared.is_some_and(|n| n > request.max_body_bytes)
        || body.len() as u64 > request.max_body_bytes
    {
        return none(status);
    }
    HttpOutcome {
        status,
        retry_after: None,
        body: Some(body),
        timed_out: false,
    }
}

/// The one recorded exchange of an HTTP case: the request must be the extension's.
fn http_exchange<'a>(case: &'a Value, request: &HttpRequest) -> &'a Value {
    let exchanges = case["exchanges"].as_array().unwrap();
    assert_eq!(exchanges.len(), 1, "{}", case["name"]);
    let recorded = &exchanges[0]["request"];
    let name = text(&case["name"]);
    let init = &recorded["init"];
    assert_eq!(request.url, text(&recorded["url"]), "{name}");
    let method = match request.method {
        HttpMethod::Get => "GET",
        HttpMethod::Post => "POST",
    };
    assert_eq!(method, init["method"].as_str().unwrap_or("GET"), "{name}");
    assert_eq!(request.body.as_deref(), init["body"].as_str(), "{name}");
    let headers: Vec<(String, String)> = request
        .headers
        .iter()
        .map(|h| (h.name.to_lowercase(), h.value.clone()))
        .collect();
    let expected: Vec<(String, String)> = init["headers"]
        .as_object()
        .map(|map| {
            map.iter()
                .map(|(k, v)| (k.to_lowercase(), text(v).to_string()))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(headers, expected, "{}", case["name"]);
    &exchanges[0]["reply"]
}

fn coverage_text(coverage: NftCoverage) -> &'static str {
    match coverage {
        NftCoverage::Complete => "complete",
        NftCoverage::Incomplete => "incomplete",
        NftCoverage::None => "none",
        NftCoverage::Unavailable => "unavailable",
    }
}

/// A discovery as the extension's `listOwnedNfts` returns it. The image is normalised as the
/// export's candidate is (`ffi_nft::candidate`): the core leaves the source's text untouched.
fn discovery_json(discovery: &NftDiscovery, network: NetworkId) -> Value {
    let limits = &NFT_METADATA_LIMITS;
    let nfts: Vec<Value> = discovery
        .nfts
        .iter()
        .map(|nft| {
            let contract = felt::canonical(&nft.id.contract);
            let token_id = nft.id.token_id.to_decimal();
            json!({
                "collection": nft.collection,
                "contract": contract,
                "id": format!("{}:{contract}:{token_id}", network.catalog_id()),
                "image": normalize_image_url(&nft.image, limits.url_length, limits.art_data_uri_length),
                "name": nft.name,
                "networkId": network.catalog_id(),
                "tokenId": token_id,
            })
        })
        .collect();
    json!({ "coverage": coverage_text(discovery.coverage), "nfts": nfts })
}

/// One `listOwnedNfts` case through `PendingDiscovery`. NFTs are on (the handler's gate is the
/// `discover` block's); `starkscan` is the built-in source's switch, which the core reads, with
/// the explorer lane's preferences, as `explorer_allowed`.
fn run_discovery(case: &Value, policy: &NftPolicy) {
    let input = &case["input"];
    let net = network(&input["networkId"]);
    let prefs = &case["preferences"];
    let stored = json!({ "schema": "bramble.mobile.portfolio.v1", "tokens": [],
                         "hiddenTokens": [], "displayCurrency": "usd",
                         "explorerFallback": prefs.get("explorerFallback").unwrap_or(&json!({})) });
    let lane = TokenPreferences::new(
        Some(stored.to_string()),
        catalogs(),
        bramble_core::PORTFOLIO_POLICY,
    );
    let rpc_override = prefs["rpcOverrides"].get(net.catalog_id()).is_some();
    let explorer_allowed =
        input["starkscan"] == true && lane.explorer_fallback_allowed(net, rpc_override);
    let owner = text(&input["address"]);
    let discovery = DiscoveryInput {
        owner,
        network: net,
        indexer_url: input["indexerUrl"].as_str(),
        nfts_shown: true,
        explorer_allowed,
    };
    let judged = match PendingDiscovery::start(&discovery, policy) {
        DiscoveryStart::Settled(settled) => {
            assert_eq!(case["exchanges"], json!([]), "{}", case["name"]);
            settled
        }
        DiscoveryStart::Send(pending, request) => {
            let reply = http_exchange(case, &request);
            pending.judge(&outcome(&request, reply))
        }
    };
    assert_eq!(
        discovery_json(&judged, net),
        case["result"],
        "{}",
        case["name"]
    );
}

#[test]
fn the_indexer_lane_matches_the_extension() {
    const DEPARTURE_CASE: &str =
        "malformed and duplicate records are dropped, the list is incomplete";
    const OVERSIZE_TOKEN_ID: &str =
        "888888888888888888888888888888888888888888888888888888888888888888888888888888";
    let mut departed = 0;
    for mut case in cases("indexer", 16) {
        // Only the recorded token id beyond u256 is omitted. Keep the expectation independent
        // of the production parser so it detects any other token id being dropped.
        if case["name"] == DEPARTURE_CASE {
            let nfts = case["result"]["nfts"].as_array_mut().unwrap();
            let before = nfts.len();
            nfts.retain(|nft| nft["tokenId"] != OVERSIZE_TOKEN_ID);
            assert_eq!(nfts.len() + 1, before);
            assert_eq!(case["result"]["coverage"], "incomplete");
            departed += 1;
        }
        run_discovery(&case, &NFT_POLICY);
    }
    assert_eq!(departed, 1, "the past-u256 departure is the one recorded");
}

#[test]
fn the_starkscan_lane_matches_the_extension() {
    for case in cases("starkscan", 28) {
        // Mobile has no explorer base override; the core takes the base from its policy.
        let base = case["preferences"]["explorerApiUrls"]["SN_MAIN"].as_str();
        let policy = NftPolicy {
            starkscan_api_base: match base {
                Some("https://explorer.example/v1") => "https://explorer.example/v1",
                Some(other) => panic!("unexpected base {other}"),
                None => NFT_POLICY.starkscan_api_base,
            },
            ..NFT_POLICY
        };
        run_discovery(&case, &policy);
    }
}

/// `value` with every hex string in one spelling, so a recorded call matches the core's.
fn spelled(value: &Value) -> Value {
    match value {
        Value::String(text) if text.starts_with("0x") => match felt::parse(&text.to_lowercase()) {
            Some(felt) => json!(felt::canonical(&felt)),
            None => value.clone(),
        },
        Value::Array(items) => Value::Array(items.iter().map(spelled).collect()),
        Value::Object(map) => map.iter().map(|(k, v)| (k.clone(), spelled(v))).collect(),
        other => other.clone(),
    }
}

/// The node's reply to `request`, from the recorded exchange's `reply`.
fn rpc_reply(request: &RpcRequest, reply: &Value) -> RpcReply {
    if reply == "transport" {
        return RpcReply {
            id: request.id,
            status: 0,
            body: None,
        };
    }
    let mut body = json!({ "jsonrpc": "2.0", "id": request.id });
    for (key, value) in reply.as_object().unwrap() {
        body[key] = value.clone();
    }
    RpcReply {
        id: request.id,
        status: 200,
        body: Some(body.to_string()),
    }
}

/// Drives a read over the case's exchanges in order: each call must be the one the extension
/// made, and the read must stop where the extension's did.
fn drive<T>(
    case: &Value,
    first: RpcRequest,
    mut judge: impl FnMut(&RpcReply, u64) -> ReadStep<T>,
) -> ReadStep<T> {
    let exchanges = case["exchanges"].as_array().unwrap();
    let mut request = first;
    for (at, exchange) in exchanges.iter().enumerate() {
        let body: Value = serde_json::from_str(&request.body).unwrap();
        assert_eq!(body["method"], exchange["method"], "{}", case["name"]);
        assert_eq!(
            spelled(&body["params"]),
            spelled(&exchange["params"]),
            "{} call {at}",
            case["name"]
        );
        match judge(&rpc_reply(&request, &exchange["reply"]), at as u64 + 2) {
            ReadStep::Request(next) => request = next,
            done => {
                assert_eq!(at + 1, exchanges.len(), "{} stopped early", case["name"]);
                return done;
            }
        }
    }
    panic!(
        "{} asked for more calls than the extension made",
        case["name"]
    );
}

fn refusal(error: Error) -> String {
    match error {
        Error::InvalidInput { reason } => reason,
        other => panic!("{other:?}"),
    }
}

fn standard_text(standard: NftStandard) -> &'static str {
    match standard {
        NftStandard::Erc721 => "ERC721",
        NftStandard::Erc1155 => "ERC1155",
    }
}

fn felt_of(text: &str) -> Felt {
    felt::parse(text).unwrap_or_else(|| panic!("{text}"))
}

#[test]
fn the_ownership_reproof_matches_the_extension() {
    for case in cases("ownership", 21) {
        let input = &case["input"];
        let token_id = parse_token_id(text(&input["tokenId"])).unwrap();
        let read = OwnershipRead::new(
            felt_of(text(&input["contractAddress"])),
            felt_of(text(&input["accountAddress"])),
            token_id,
        );
        let result = match read {
            Err(error) => json!({ "error": refusal(error) }),
            Ok(mut read) => {
                let first = read.start(1);
                match drive(&case, first, |r, id| read.judge(r, id)) {
                    ReadStep::Done(owned) => json!({
                        "balance": owned.balance.to_decimal(),
                        "standard": standard_text(owned.standard),
                    }),
                    ReadStep::Failed => json!({ "error": "Could not read NFT ownership" }),
                    // The host restarts on its next endpoint; with none, the fetch's own error.
                    ReadStep::Transport => json!({ "error": "fetch failed" }),
                    ReadStep::Request(_) => unreachable!(),
                }
            }
        };
        assert_eq!(result, case["result"], "{}", case["name"]);
    }
}

#[test]
fn the_token_uri_read_matches_the_extension() {
    for case in cases("tokenUri", 20) {
        let input = &case["input"];
        let token_id = parse_token_id(text(&input["tokenId"])).unwrap();
        let read = TokenUriRead::new(
            felt_of(text(&input["contractAddress"])),
            token_id,
            NFT_METADATA_LIMITS.uri_bytes,
        );
        let result = match read {
            Err(error) => json!({ "error": refusal(error) }),
            Ok(mut read) => {
                let first = read.start(1);
                match drive(&case, first, |r, id| read.judge(r, id)) {
                    ReadStep::Done(uri) => json!({ "uri": uri }),
                    ReadStep::Failed => json!({ "error": "Could not read NFT metadata URI" }),
                    ReadStep::Transport => json!({ "error": "fetch failed" }),
                    ReadStep::Request(_) => unreachable!(),
                }
            }
        };
        assert_eq!(result, case["result"], "{}", case["name"]);
    }
}

/// `NftTokenMetadata` as the extension's `resolveNftMetadataUri` returns it.
fn metadata_json(metadata: Option<NftTokenMetadata>) -> Value {
    let Some(m) = metadata else {
        return Value::Null;
    };
    let attributes: Vec<Value> = m
        .attributes
        .iter()
        .map(|a| {
            let mut out = json!({ "traitType": a.trait_type, "value": a.value });
            if let Some(display) = &a.display_type {
                out["displayType"] = json!(display);
            }
            out
        })
        .collect();
    let animation = match &m.animation {
        Some(NftAnimation::Html(uri)) => uri.as_str(),
        None => "",
    };
    json!({
        "animationUrl": animation,
        "attributes": attributes,
        "collection": m.collection,
        "description": m.description,
        "externalUrl": m.external_url,
        "image": m.image,
        "name": m.name,
    })
}

#[test]
fn metadata_resolution_matches_the_extension() {
    for case in cases("metadata", 33) {
        let metadata = match resolve_metadata_uri(text(&case["uri"]), &NFT_METADATA_LIMITS) {
            MetadataSource::Resolved(metadata) => {
                assert_eq!(case["exchanges"], json!([]), "{}", case["name"]);
                metadata
            }
            MetadataSource::Fetch(request) => {
                let reply = http_exchange(&case, &request);
                metadata_fetch_judge(&outcome(&request, reply), &NFT_METADATA_LIMITS)
            }
        };
        assert_eq!(metadata_json(metadata), case["result"], "{}", case["name"]);
    }
}

#[test]
fn the_art_rules_match_the_extension() {
    let limits = &NFT_METADATA_LIMITS;
    let rules = cases("image", 3);
    let rule = |name: &str, count| {
        let pairs = rules
            .iter()
            .find(|case| case["name"] == name)
            .unwrap_or_else(|| panic!("{name}"))["pairs"]
            .as_array()
            .unwrap();
        assert_eq!(pairs.len(), count, "{name}");
        pairs
    };
    // The extension's rules take any value; the core reads a non-string field as "".
    fn input(pair: &Value) -> &str {
        pair["input"].as_str().unwrap_or("")
    }
    for pair in rule("normalizeImageUrl", 37) {
        let out = normalize_image_url(input(pair), limits.url_length, limits.art_data_uri_length);
        assert_eq!(out, text(&pair["output"]), "{}", pair["input"]);
    }
    for pair in rule("normalizeAnimationUri", 11) {
        let out = match normalize_animation_uri(input(pair), limits.art_data_uri_length) {
            Some(NftAnimation::Html(uri)) => uri,
            None => String::new(),
        };
        assert_eq!(out, text(&pair["output"]), "{}", pair["input"]);
    }
    for pair in rule("normalizeNftHttpsUrl", 7) {
        let out = normalize_https_url(input(pair), limits.url_length);
        assert_eq!(out, text(&pair["output"]), "{}", pair["input"]);
    }
}

#[test]
fn the_transfer_calls_match_the_extension() {
    for case in cases("calls", 16) {
        let input = &case["input"];
        let standard = match text(&input["standard"]) {
            "ERC721" => NftStandard::Erc721,
            "ERC1155" => NftStandard::Erc1155,
            other => panic!("{other}"),
        };
        // A spelling outside the strict felt grammar never reaches the builder as a felt: the
        // core refuses it as the builder refuses it.
        let address = |key: &str| felt::parse(text(&input[key])).unwrap_or(Felt::ZERO);
        let token_id = parse_token_id(text(&input["tokenId"])).unwrap();
        let result = match transfer_call(
            standard,
            address("contract"),
            address("from"),
            address("to"),
            token_id,
        ) {
            Ok(call) => json!({ "call": {
                "calldata": call.calldata.iter().map(|f| f.to_biguint().to_string()).collect::<Vec<_>>(),
                "contractAddress": felt::canonical(&call.contract_address),
                "entrypoint": call.entrypoint,
            }}),
            Err(refusal) => json!({ "error": refusal.to_string() }),
        };
        assert_eq!(result, case["result"], "{}", case["name"]);
    }
}
