//! `sponsored-deploy.test.ts`'s rules in brief; `bramble-core`'s `sponsored_deploy_parity.rs`
//! replays the extension's every case.

use super::*;
use serde_json::json;

const KEY: Felt = Felt::from_hex_unchecked("0x1234");
const OZ: Felt = Felt::from_hex_unchecked("0xaa");
const ARGENT: Felt = Felt::from_hex_unchecked("0xbb");
const CLASSES: [SponsoredClass; 2] = [
    SponsoredClass {
        class_hash: OZ,
        shape: ConstructorShape::OpenZeppelin,
    },
    SponsoredClass {
        class_hash: ARGENT,
        shape: ConstructorShape::Argent,
    },
];
const RELAY: Relay<'static> = Relay {
    url: "https://gateway.test/sponsor",
    rpc_id: "bramble-strk20",
    deadline_ms: 20_000,
    max_body_bytes: 1024 * 1024,
};

fn oz() -> Deployment {
    Deployment {
        class_hash: OZ,
        salt: KEY,
        constructor_calldata: vec![KEY],
    }
}

fn data() -> (Felt, Value) {
    let deployment = oz();
    let address = deployment.address().unwrap();
    (address, deployment_data(&address, &deployment).unwrap())
}

fn reply(status: u16, body: &str) -> HttpOutcome {
    HttpOutcome {
        status,
        retry_after: None,
        body: Some(body.as_bytes().to_vec()),
        timed_out: false,
    }
}

fn rpc(status: u16, fields: Value) -> HttpOutcome {
    let mut body = json!({ "id": "bramble-strk20", "jsonrpc": "2.0" });
    for (key, value) in fields.as_object().unwrap() {
        body[key] = value.clone();
    }
    reply(status, &body.to_string())
}

#[test]
fn only_the_listed_classes_with_their_constructors_are_sponsored() {
    let argent = |calldata: Vec<Felt>| Deployment {
        class_hash: ARGENT,
        salt: KEY,
        constructor_calldata: calldata,
    };
    assert!(sponsorable(&CLASSES, &oz()));
    assert!(sponsorable(
        &CLASSES,
        &argent(vec![Felt::ZERO, KEY, Felt::ONE])
    ));
    assert!(!sponsorable(
        &CLASSES,
        &argent(vec![Felt::ZERO, KEY, Felt::ZERO])
    ));
    assert!(!sponsorable(&CLASSES, &argent(vec![KEY])));
    assert!(!sponsorable(
        &CLASSES,
        &Deployment {
            constructor_calldata: vec![Felt::ZERO],
            ..oz()
        }
    ));
    assert!(sponsorable_class(&CLASSES, &ARGENT));
    assert!(!sponsorable_class(&CLASSES, &KEY));
}

#[test]
fn the_data_must_reproduce_the_address() {
    let (address, data) = data();
    assert_eq!(data["version"], json!(1));
    assert_eq!(data["address"], json!(felt::canonical(&address)));
    assert!(deployment_data(&(address + Felt::ONE), &oz()).is_none());
    assert!(deployment_data(&Felt::ZERO, &oz()).is_none());
}

#[test]
fn both_requests_carry_the_same_frozen_deployment() {
    let (_, data) = data();
    let quote = RELAY.quote_request(&data);
    let execute = RELAY.execute_request(&data);
    assert_eq!(quote.url, RELAY.url);
    assert_eq!(quote.headers[0].value, "application/json");
    let body = quote.body.unwrap();
    assert!(body.starts_with(
        r#"{"id":"bramble-strk20","jsonrpc":"2.0","method":"paymaster_buildTransaction","params":{"parameters":{"fee_mode":{"mode":"sponsored"},"version":"0x1"},"transaction":{"deployment":{"address":"#
    ));
    assert_eq!(
        execute.body.unwrap(),
        body.replace("paymaster_buildTransaction", "paymaster_executeTransaction")
    );
}

#[test]
fn only_a_clean_error_below_500_is_a_refusal() {
    let clean = json!({ "error": { "code": 1, "message": "no" } });
    assert_eq!(
        classify(&RELAY, &rpc(404, clean.clone())),
        RelayAnswer::Refused("no".into())
    );
    assert_eq!(classify(&RELAY, &rpc(500, clean)), RelayAnswer::Lost);
    let whole = r#"{"error":{"code":1.0,"message":"m"},"id":"bramble-strk20","jsonrpc":"2.0"}"#;
    assert_eq!(
        classify(&RELAY, &reply(200, whole)),
        RelayAnswer::Refused("m".into())
    );
    let beside = json!({ "error": { "code": 1, "message": "m" }, "result": null });
    assert_eq!(classify(&RELAY, &rpc(200, beside)), RelayAnswer::Lost);
    assert_eq!(
        classify(&RELAY, &rpc(404, json!({ "result": 1 }))),
        RelayAnswer::Lost
    );
    let mut transport = reply(200, "");
    transport.body = None;
    assert_eq!(classify(&RELAY, &transport), RelayAnswer::Lost);
}

#[test]
fn a_quote_must_echo_the_deployment_exactly() {
    let (_, data) = data();
    let quote = |deployment: Value| {
        let result = json!({
            "deployment": deployment,
            "parameters": { "fee_mode": { "mode": "sponsored" }, "version": "0x1" },
            "type": "deploy",
        });
        judge_quote(&RELAY, &rpc(200, json!({ "result": result })), &data)
    };
    assert_eq!(quote(data.clone()), QuoteVerdict::Sponsored);
    let mut padded = data.clone();
    padded["salt"] = json!(format!("0x{:0>64}", "1234"));
    padded["sigdata"] = Value::Null;
    assert_eq!(quote(padded), QuoteVerdict::Sponsored);
    let mut appended = data.clone();
    appended["calldata"] = json!([felt::canonical(&KEY), "0x0"]);
    assert_eq!(quote(appended), QuoteVerdict::Unavailable);
    let mut upper = data.clone();
    upper["salt"] = json!("0x1234".to_uppercase());
    assert_eq!(quote(upper), QuoteVerdict::Unavailable);
    let refused = rpc(
        403,
        json!({ "error": { "code": -32000, "message": "budget" } }),
    );
    assert_eq!(
        judge_quote(&RELAY, &refused, &data),
        QuoteVerdict::Refused("budget".into())
    );
}

#[test]
fn a_broadcast_is_a_hash_a_refusal_or_indeterminate() {
    let hash = |value: Value| judge_execute(&RELAY, &rpc(200, json!({ "result": value })));
    assert_eq!(
        hash(json!({ "transaction_hash": "0x5ab" })),
        ExecuteVerdict::Hash(Felt::from(0x5ab_u64))
    );
    assert_eq!(
        hash(json!({ "transaction_hash": "0x0" })),
        ExecuteVerdict::Indeterminate
    );
    assert_eq!(hash(json!({})), ExecuteVerdict::Indeterminate);
    assert_eq!(
        judge_execute(&RELAY, &reply(502, "bad gateway")),
        ExecuteVerdict::Indeterminate
    );
}
