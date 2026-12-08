//! Audit A17's client blocks (`fixtures/extension-sponsored-deploy.jsonl`): which classes and
//! constructors the sponsor takes (`classes`, `deployments`), the deployment data (`data`), and
//! the `wire` block: the exact requests, how one relay answer is classified, and the quote and
//! broadcast judges. The `request` block's `networks` line, and the store, hold, offer and submit
//! blocks, are read with the export that owns them.

use serde_json::Value;
use starknet_wallet_core::gasless::sponsored_deploy::{
    classify, deployment_data, judge_execute, judge_quote, sponsorable, sponsorable_class,
    ConstructorShape, ExecuteVerdict, QuoteVerdict, Relay, RelayAnswer, SponsoredClass,
};
use starknet_wallet_core::js::json::JsValue;
use starknet_wallet_core::portfolio::wire::{HttpMethod, HttpOutcome};
use starknet_wallet_core::send::sign::Deployment;
use starknet_wallet_core::{felt, Felt};

const RELAY: Relay<'static> = Relay {
    url: "https://gateway.test/sponsor",
    rpc_id: "bramble-strk20",
    deadline_ms: 20_000,
    max_body_bytes: 1024 * 1024,
};

/// Every line of `block`, asserting the count the generator wrote.
pub fn cases(block: &str, count: usize) -> Vec<Value> {
    let found: Vec<Value> = include_str!("fixtures/extension-sponsored-deploy.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).expect("a JSON line"))
        .filter(|case: &Value| case["block"] == block)
        .collect();
    assert_eq!(found.len(), count, "{block} lines");
    found
}

/// A felt as the extension writes it: hex with any padding or case, or decimal calldata.
pub fn felt_of(value: &Value) -> Felt {
    let text = value.as_str().expect("a felt string");
    let Some(digits) = text.strip_prefix("0x") else {
        return Felt::from_dec_str(text).expect("a decimal felt");
    };
    let digits = digits.trim_start_matches('0');
    Felt::from_hex(&format!(
        "0x{}",
        if digits.is_empty() { "0" } else { digits }
    ))
    .expect("a felt")
}

/// Bramble's sponsored classes, from its account catalog.
fn classes() -> Vec<SponsoredClass> {
    let catalog = bramble_core::catalogs::accounts::catalog();
    vec![
        SponsoredClass {
            class_hash: catalog.open_zeppelin_class,
            shape: ConstructorShape::OpenZeppelin,
        },
        SponsoredClass {
            class_hash: catalog.argent_default,
            shape: ConstructorShape::Argent,
        },
        SponsoredClass {
            class_hash: catalog.argent_xverse,
            shape: ConstructorShape::Argent,
        },
    ]
}

fn felts(value: &Value) -> Vec<Felt> {
    value.as_array().unwrap().iter().map(felt_of).collect()
}

#[test]
fn sponsored_classes_and_constructors_are_the_extensions() {
    let classes = classes();
    for case in cases("classes", 8) {
        let class = felt_of(&case["classHash"]);
        assert_eq!(
            sponsorable_class(&classes, &class),
            case["sponsorable"] == true,
            "{}",
            case["name"]
        );
    }
    for case in cases("deployments", 14) {
        let deployment = Deployment {
            class_hash: felt_of(&case["classHash"]),
            salt: Felt::ZERO,
            constructor_calldata: felts(&case["calldata"]),
        };
        assert_eq!(
            sponsorable(&classes, &deployment),
            case["sponsorable"] == true,
            "{}",
            case["name"]
        );
    }
}

/// The OpenZeppelin deployment every `wire` line is about, and its data.
fn wire_data() -> (Deployment, Felt, Value) {
    let case = &cases("data", 7)[0];
    let input = &case["deployment"];
    let deployment = Deployment {
        class_hash: felt_of(&input["classHash"]),
        salt: felt_of(&input["addressSalt"]),
        constructor_calldata: felts(&input["constructorCalldata"]),
    };
    let address = felt_of(&input["contractAddress"]);
    let data = deployment_data(&address, &deployment).unwrap();
    (deployment, address, data)
}

#[test]
fn deployment_data_reproduces_the_address_or_is_refused() {
    for case in cases("data", 7) {
        let input = &case["deployment"];
        let deployment = Deployment {
            class_hash: felt_of(&input["classHash"]),
            salt: felt_of(&input["addressSalt"]),
            constructor_calldata: felts(&input["constructorCalldata"]),
        };
        let data = deployment_data(&felt_of(&input["contractAddress"]), &deployment);
        match case["answer"].get("data") {
            Some(expected) => assert_eq!(data.as_ref(), Some(expected), "{}", case["name"]),
            None => assert!(data.is_none(), "{}", case["name"]),
        }
    }
}

fn wire(kind: &str, count: usize) -> Vec<Value> {
    let lines: Vec<Value> = cases("wire", 97)
        .into_iter()
        .filter(|case| case["kind"] == kind)
        .collect();
    assert_eq!(lines.len(), count, "{kind} lines");
    lines
}

#[test]
fn requests_are_byte_for_byte_the_extensions() {
    let (_, _, data) = wire_data();
    for case in wire("request", 3) {
        let request = match case["name"].as_str().unwrap() {
            "quote" => RELAY.quote_request(&data),
            "execute" => RELAY.execute_request(&data),
            _ => continue, // `networks`: Bramble's relay table, read with its constants.
        };
        assert_eq!(case["data"], data);
        let sent = &case["sent"];
        assert_eq!(request.method, HttpMethod::Post);
        assert_eq!(sent["method"], "POST");
        assert_eq!(request.url, sent["url"].as_str().unwrap());
        assert_eq!(request.body.as_deref(), sent["body"].as_str());
        let headers: Vec<(String, String)> = request
            .headers
            .iter()
            .map(|h| (h.name.clone(), h.value.clone()))
            .collect();
        let expected: Vec<(String, String)> = sent["headers"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().into()))
            .collect();
        assert_eq!(headers, expected);
        // `UNTRUSTED_REQUEST_INIT`: the host sends no credentials, follows no redirect and no
        // referrer (`HttpRequest`'s contract); the deadline and bound are the request's.
        assert_eq!(
            (
                &sent["credentials"],
                &sent["redirect"],
                &sent["referrerPolicy"]
            ),
            (&"omit".into(), &"error".into(), &"no-referrer".into())
        );
        assert_eq!(
            (request.deadline_ms, request.max_body_bytes),
            (20_000, 1 << 20)
        );
    }
}

/// The host's view of a scripted reply: a transport failure has no body; an oversized stream is
/// passed through whole so the core's own bound decides.
fn outcome(reply: &Value) -> HttpOutcome {
    let status = reply["status"].as_u64().unwrap_or(0) as u16;
    let body = if reply["throws"] == true {
        None
    } else if let Some(fill) = reply["fill"].as_u64() {
        Some(vec![b'x'; fill as usize])
    } else {
        Some(reply["body"].as_str().unwrap().as_bytes().to_vec())
    };
    HttpOutcome {
        status,
        retry_after: None,
        body,
        timed_out: false,
    }
}

fn plain(value: &JsValue) -> Value {
    serde_json::from_str(&value.to_json()).unwrap()
}

#[test]
fn each_answer_is_classified_as_the_extension_classified_it() {
    for case in wire("classify", 36) {
        let answer = &case["answer"];
        let expected = match answer["kind"].as_str().unwrap() {
            "lost" => "lost".to_string(),
            "refused" => format!("refused {}", answer["message"].as_str().unwrap()),
            _ => format!("result {}", answer["result"]),
        };
        let got = match classify(&RELAY, &outcome(&case["reply"])) {
            RelayAnswer::Lost => "lost".to_string(),
            RelayAnswer::Refused(message) => format!("refused {message}"),
            RelayAnswer::Result(result) => format!("result {}", plain(&result)),
        };
        assert_eq!(got, expected, "{}", case["name"]);
    }
}

fn refusal_reason(answer: &Value) -> Option<String> {
    (answer["error"]["name"] == "SponsoredDeployRefusedError")
        .then(|| answer["error"]["reason"].as_str().unwrap().to_string())
}

#[test]
fn quotes_are_judged_as_the_extension_judged_them() {
    let (_, _, data) = wire_data();
    for case in wire("quote", 42) {
        let answer = &case["answer"];
        let expected = if let Some(quote) = answer.get("quote") {
            // The wallet keeps its own frozen copy, whatever spelling the echo used.
            assert_eq!(quote["deployment"], data);
            QuoteVerdict::Sponsored
        } else if let Some(reason) = refusal_reason(answer) {
            QuoteVerdict::Refused(reason)
        } else {
            assert_eq!(answer["error"]["name"], "SponsoredDeployUnavailableError");
            QuoteVerdict::Unavailable
        };
        assert_eq!(
            judge_quote(&RELAY, &outcome(&case["reply"]), &data),
            expected,
            "{}",
            case["name"]
        );
    }
}

#[test]
fn broadcasts_are_judged_as_the_extension_judged_them() {
    for case in wire("execute", 16) {
        let answer = &case["answer"];
        if case["unlocked"] == false {
            // The lock check is the caller's, before the request leaves: nothing was posted.
            assert_eq!(
                (case["posted"].as_u64(), &answer["error"]["message"]),
                (Some(0), &"wallet locked".into())
            );
            continue;
        }
        let expected = if let Some(hash) = answer.get("transactionHash") {
            // The extension hands on the relay's spelling (padded here); the core's is canonical.
            ExecuteVerdict::Hash(felt_of(hash))
        } else if let Some(reason) = refusal_reason(answer) {
            ExecuteVerdict::Refused(reason)
        } else {
            assert_eq!(answer["error"]["name"], "IndeterminateRpcWriteError");
            ExecuteVerdict::Indeterminate
        };
        assert_eq!(
            judge_execute(&RELAY, &outcome(&case["reply"])),
            expected,
            "{}",
            case["name"]
        );
        if let ExecuteVerdict::Hash(hash) = expected {
            assert_eq!(felt::canonical(&hash), "0x5ab");
        }
    }
}
