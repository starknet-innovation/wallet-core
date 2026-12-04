//! The extension's `getArgentMultisigSignerPublicKeys` cases
//! (`packages/features/multisig/tests/chain-reads.test.ts:298-420`), with its values, and one
//! case per bound and refusal in `chain.ts:238-353`.

use serde_json::{json, Value};

use super::*;
use crate::accounts::multisig::signer_guid_hex;
use crate::accounts::multisig::tests::class;

const ADDRESS: &str = "0x111";
const BLOCK_HASH: &str = "0xabc";
const SEPOLIA_CHAIN_ID: &str = "0x534e5f5345504f4c4941";

fn guid(key: &str) -> Felt {
    felt::parse(&signer_guid_hex(key).unwrap()).unwrap()
}

fn read(guids: &[Felt]) -> SignerLinkedRead {
    SignerLinkedRead::new(NetworkId::Sepolia, ADDRESS, guids, &class()).unwrap()
}

/// Answers every request through `node` (given the method and params, a JSON-RPC `result` or
/// `error` member as an object) and returns the bodies sent.
fn run(read: &mut SignerLinkedRead, mut node: impl FnMut(&str, &Value) -> Value) -> Vec<Value> {
    let mut sent = Vec::new();
    while let Some(request) = read.next_request() {
        let body: Value = serde_json::from_str(&request.body).unwrap();
        let mut reply = node(body["method"].as_str().unwrap(), &body["params"]);
        reply["jsonrpc"] = json!("2.0");
        reply["id"] = json!(request.id);
        read.accept_response(request.id, &reply.to_string())
            .unwrap();
        sent.push(body);
        assert!(sent.len() < 2_000, "unbounded");
    }
    sent
}

/// A node at block 123 (`0xabc`) where the multisig was deployed at `deployed`, answering
/// `getEvents` through `events` (given the page's filter).
fn node(
    deployed: u64,
    mut events: impl FnMut(&Value) -> Value,
) -> impl FnMut(&str, &Value) -> Value {
    move |method, params| match method {
        "starknet_chainId" => json!({ "result": SEPOLIA_CHAIN_ID }),
        "starknet_blockHashAndNumber" => {
            json!({ "result": { "block_hash": BLOCK_HASH, "block_number": 123 } })
        }
        "starknet_getClassHashAt" => match params["block_id"]["block_number"].as_u64() {
            Some(number) if number < deployed => {
                json!({ "error": { "code": 20, "message": "Contract not found" } })
            }
            _ => json!({ "result": class().class_hash() }),
        },
        "starknet_getEvents" => events(&params["filter"]),
        other => panic!("unexpected {other}"),
    }
}

fn event(guid: &Felt, data: &[&str]) -> Value {
    json!({
        "block_hash": BLOCK_HASH, "block_number": 100, "data": data, "from_address": ADDRESS,
        "keys": ["0x1", felt::canonical(guid)], "transaction_hash": "0x789"
    })
}

/// `chain-reads.test.ts:299-346`: both Stark keys recovered, in GUID order, from one page read
/// from the deployment block (found by bisection) to the pin.
#[test]
fn linked_stark_keys_are_recovered_in_guid_order() {
    let keys = ["0x123", "0x456"];
    let mut guids: Vec<Felt> = keys.iter().map(|key| guid(key)).collect();
    guids.sort();
    let mut read = read(&guids);
    let sent = run(
        &mut read,
        node(
            100,
            |_| json!({ "result": { "events": keys.map(|k| event(&guid(k), &["0x0", k])) } }),
        ),
    );
    let mut expected: Vec<String> = keys.iter().map(|k| k.to_string()).collect();
    expected.sort_by_key(|key| guid(key));
    assert_eq!(
        read.discovery(),
        Some(SignerDiscovery {
            signer_public_keys: expected,
            unsupported_signers: Vec::new(),
        })
    );
    assert!(read.completed());
    let pages: Vec<&Value> = sent
        .iter()
        .filter(|body| body["method"] == "starknet_getEvents")
        .collect();
    assert_eq!(pages.len(), 1);
    let filter = &pages[0]["params"]["filter"];
    assert_eq!(filter["address"], json!(ADDRESS));
    assert_eq!(filter["from_block"], json!({ "block_number": 100 }));
    assert_eq!(filter["to_block"], json!({ "block_hash": BLOCK_HASH }));
    assert_eq!(filter["chunk_size"], json!(100));
    assert_eq!(
        filter["keys"],
        json!([
            [felt::canonical(&kms::selector("SignerLinked"))],
            guids.iter().map(felt::canonical).collect::<Vec<_>>()
        ])
    );
}

/// `chain-reads.test.ts:348-379`: a Stark key that does not derive to its event's GUID ends the
/// read with nothing found.
#[test]
fn a_key_that_does_not_derive_to_its_guid_finds_nothing() {
    let guids = [guid("0x123")];
    let mut read = read(&guids);
    run(
        &mut read,
        node(
            0,
            |_| json!({ "result": { "events": [event(&guid("0x123"), &["0x0", "0x456"])] } }),
        ),
    );
    assert_eq!(read.discovery(), Some(SignerDiscovery::default()));
    assert!(!read.completed());
}

/// `chain-reads.test.ts:381-420`: other schemes are listed, never asked a Stark key.
#[test]
fn other_schemes_are_listed_by_kind() {
    let guids = [Felt::from(0x123u64), Felt::from(0x456u64)];
    let mut read = read(&guids);
    run(
        &mut read,
        node(
            0,
            |_| json!({ "result": { "events": [event(&guids[0], &["0x2"]), event(&guids[1], &["0x4"])] } }),
        ),
    );
    assert_eq!(
        read.discovery(),
        Some(SignerDiscovery {
            signer_public_keys: Vec::new(),
            unsupported_signers: vec![
                UnsupportedSigner {
                    guid: "0x123".into(),
                    kind: UnsupportedSignerKind::Secp256r1
                },
                UnsupportedSigner {
                    guid: "0x456".into(),
                    kind: UnsupportedSignerKind::Webauthn
                },
            ],
        })
    );
}

/// `linkedSigner` and `rememberLinkedSigner`: a GUID outside the set is ignored; an unknown
/// scheme or two events disagreeing about one GUID end the read with nothing found.
#[test]
fn events_are_checked_one_by_one() {
    let guids = [guid("0x123")];
    let outsider = event(&Felt::from(0x999u64), &["0x7"]);
    let mut read = self::read(&guids);
    run(
        &mut read,
        node(
            0,
            |_| json!({ "result": { "events": [outsider, event(&guid("0x123"), &["0x0", "0x123"])] } }),
        ),
    );
    assert_eq!(read.discovery().unwrap().signer_public_keys, ["0x123"]);
    for events in [
        json!([event(&guid("0x123"), &["0x5"])]),
        json!([
            event(&guid("0x123"), &["0x0", "0x123"]),
            event(&guid("0x123"), &["0x1"])
        ]),
        json!([{ "keys": ["0x1"], "data": [] }]),
        json!([event(&guid("0x123"), &["0x0", "0x0"])]),
        json!("none"),
    ] {
        let mut read = self::read(&guids);
        run(
            &mut read,
            node(0, |_| json!({ "result": { "events": events } })),
        );
        assert!(!read.completed(), "{events}");
        assert_eq!(read.discovery(), Some(SignerDiscovery::default()));
    }
    // The same event twice is one signer.
    let mut read = self::read(&guids);
    let twice = event(&guid("0x123"), &["0x0", "0x123"]);
    run(
        &mut read,
        node(0, |_| json!({ "result": { "events": [twice, twice] } })),
    );
    assert_eq!(read.discovery().unwrap().signer_public_keys, ["0x123"]);
}

/// Pages follow the continuation token, up to 256 ("…too large to verify" past it).
#[test]
fn pages_follow_the_token_up_to_the_limit() {
    let guids = [guid("0x123")];
    for (pages, completes) in [(256u32, true), (257, false)] {
        let mut read = self::read(&guids);
        let mut served = 0;
        let sent = run(
            &mut read,
            node(0, |filter| {
                served += 1;
                if served > 1 {
                    assert_eq!(
                        filter["continuation_token"],
                        json!(format!("t{}", served - 1))
                    );
                }
                let mut page = json!({ "events": [] });
                if served < pages {
                    page["continuation_token"] = json!(format!("t{served}"));
                }
                if served == pages {
                    page["events"] = json!([event(&guid("0x123"), &["0x0", "0x123"])]);
                }
                json!({ "result": page })
            }),
        );
        assert_eq!(read.completed(), completes, "{pages}");
        let asked = sent
            .iter()
            .filter(|body| body["method"] == "starknet_getEvents")
            .count();
        assert_eq!(asked as u32, pages.min(MAX_EVENT_PAGES + 1));
    }
}

/// `withPinnedBlock`: "Block not found" re-pins at most three times; the bisection is bounded by
/// the pinned block's number and its own step count.
#[test]
fn a_missing_pin_re_pins_three_times_at_most() {
    let guids = [guid("0x123")];
    for (misses, completes) in [(2, true), (3, false)] {
        let mut read = self::read(&guids);
        let mut left = misses;
        let mut events = node(0, |_| json!({ "result": { "events": [] } }));
        let sent = run(&mut read, |method, params| {
            if method == "starknet_getEvents" && left > 0 {
                left -= 1;
                return json!({ "error": { "code": 24, "message": "Block not found" } });
            }
            events(method, params)
        });
        assert_eq!(read.completed(), completes);
        let pins = sent
            .iter()
            .filter(|body| body["method"] == "starknet_blockHashAndNumber")
            .count();
        assert_eq!(pins, (misses + 1).min(3) as usize);
    }
}

#[test]
fn the_bisection_finds_the_first_deployed_block_within_its_bound() {
    let guids = [guid("0x123")];
    for deployed in [0, 1, 99, 100, 123] {
        let mut read = self::read(&guids);
        let sent = run(
            &mut read,
            node(deployed, |_| json!({ "result": { "events": [] } })),
        );
        let page = sent
            .iter()
            .find(|body| body["method"] == "starknet_getEvents")
            .unwrap();
        assert_eq!(
            page["params"]["filter"]["from_block"]["block_number"],
            json!(deployed)
        );
        let probes = sent
            .iter()
            .filter(|body| body["params"]["block_id"]["block_number"].is_u64())
            .count();
        assert!(probes <= 7, "{probes}");
    }
    // A huge chain still ends within the step bound.
    let mut read = self::read(&guids);
    let sent = run(&mut read, |method, params| match method {
        "starknet_blockHashAndNumber" => json!({ "result":
            { "block_hash": BLOCK_HASH, "block_number": 9_007_199_254_740_991u64 } }),
        _ => node(5, |_| json!({ "result": { "events": [] } }))(method, params),
    });
    assert!(read.completed());
    assert!(sent.len() < 70, "{}", sent.len());
}

/// Any other failure ends the read with nothing found: another class at the pin, another chain,
/// a transport failure, a reply past its bound.
#[test]
fn every_other_failure_finds_nothing() {
    let guids = [guid("0x123")];
    let mut read = self::read(&guids);
    run(&mut read, |method, params| match method {
        "starknet_getClassHashAt" => json!({ "result": "0x5" }),
        _ => node(0, |_| json!({ "result": { "events": [] } }))(method, params),
    });
    assert!(!read.completed());
    let mut read = self::read(&guids);
    run(&mut read, |_, _| json!({ "result": "0x534e5f4d41494e" }));
    assert!(!read.completed());
    let mut read = self::read(&guids);
    let request = read.next_request().unwrap();
    read.transport_failed(request.id);
    assert_eq!(read.discovery(), Some(SignerDiscovery::default()));
    let mut read = self::read(&guids);
    let huge = "0".repeat(MAX_EVENT_PAGE_BYTES);
    run(
        &mut read,
        node(0, |_| json!({ "result": { "events": [], "pad": huge } })),
    );
    assert!(!read.completed());
}

#[test]
fn the_guid_set_is_checked_before_any_request() {
    let class = class();
    for guids in [vec![], vec![Felt::ZERO], vec![Felt::ONE, Felt::ONE]] {
        assert!(SignerLinkedRead::new(NetworkId::Sepolia, ADDRESS, &guids, &class).is_err());
    }
    let many: Vec<Felt> = (1..=33u64).map(Felt::from).collect();
    assert!(SignerLinkedRead::new(NetworkId::Sepolia, ADDRESS, &many, &class).is_err());
    assert!(SignerLinkedRead::new(NetworkId::Sepolia, "0x0", &[Felt::ONE], &class).is_err());
    let mut read = self::read(&[Felt::ONE]);
    let request = read.next_request().unwrap();
    assert!(read.accept_response(request.id + 1, "{}").is_err());
    assert_eq!(read.next_request().unwrap().id, request.id);
}

/// `rpc-not-found.ts` matches the message in any case as well as the code: a code-less
/// "contract not found" still halves the bisection, and a code-less "block not found" re-pins.
#[test]
fn not_found_is_read_from_the_message_too() {
    let guids = [guid("0x123")];
    let mut read = self::read(&guids);
    let found = || json!({ "result": { "events": [event(&guid("0x123"), &["0x0", "0x123"])] } });
    let sent = run(&mut read, |method, params| match method {
        "starknet_getClassHashAt"
            if params["block_id"]["block_number"]
                .as_u64()
                .is_some_and(|n| n < 50) =>
        {
            json!({ "error": { "code": -32000, "message": "CONTRACT NOT FOUND" } })
        }
        _ => node(0, |_| found())(method, params),
    });
    assert!(read.completed());
    let page = sent
        .iter()
        .find(|body| body["method"] == "starknet_getEvents")
        .unwrap();
    assert_eq!(
        page["params"]["filter"]["from_block"],
        json!({ "block_number": 50 })
    );

    let mut read = self::read(&guids);
    let mut missed = false;
    let sent = run(&mut read, |method, params| {
        if method == "starknet_getEvents" && !missed {
            missed = true;
            return json!({ "error": { "code": -32000, "message": "Block Not Found" } });
        }
        node(0, |_| found())(method, params)
    });
    assert!(read.completed());
    let pins = sent
        .iter()
        .filter(|body| body["method"] == "starknet_blockHashAndNumber")
        .count();
    assert_eq!(pins, 2);
}

/// A re-pin mid-history starts the history again: a key linked on a page under the lost pin is
/// forgotten unless the new pin's pages link it again.
#[test]
fn a_re_pin_forgets_keys_linked_under_the_lost_pin() {
    let mut guids = vec![guid("0x123"), guid("0x456")];
    guids.sort();
    let mut read = self::read(&guids);
    let mut served = 0;
    run(
        &mut read,
        node(0, |_| {
            served += 1;
            match served {
                1 => json!({ "result": {
                    "events": [event(&guid("0x123"), &["0x0", "0x123"])],
                    "continuation_token": "t1"
                } }),
                2 => json!({ "error": { "code": 24, "message": "Block not found" } }),
                _ => json!({ "result": { "events": [event(&guid("0x456"), &["0x0", "0x456"])] } }),
            }
        }),
    );
    assert_eq!(
        read.discovery(),
        Some(SignerDiscovery {
            signer_public_keys: vec!["0x456".into()],
            unsupported_signers: Vec::new(),
        })
    );
    assert!(read.completed());
}

/// `acceptedBlockIdentifier` refuses a zero block hash: the read ends before pinning it.
#[test]
fn a_zero_block_hash_is_never_pinned() {
    let guids = [guid("0x123")];
    let mut read = self::read(&guids);
    let sent = run(&mut read, |method, params| match method {
        "starknet_blockHashAndNumber" => {
            json!({ "result": { "block_hash": "0x0", "block_number": 123 } })
        }
        _ => node(0, |_| json!({ "result": { "events": [] } }))(method, params),
    });
    assert_eq!(sent.len(), 2);
    assert!(!read.completed());
}
