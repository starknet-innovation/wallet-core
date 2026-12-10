//! The extension's typed-data relay (`tests/fixtures/extension-strk20-typed-relay.jsonl`)
//! against this crate: `reviewMultisigStrk20TypedData` over the parity multisig's own scope.

use serde_json::Value;
use wallet_core::js::json::{self as js, JsValue};
use wallet_core::portfolio::model::TokenConfig;

use super::typed_review::{review, Scope};
use crate::{felt, NetworkId};

const LINES: &str = include_str!("../../../tests/fixtures/extension-strk20-typed-relay.jsonl");

pub(super) fn case(name: &str) -> Value {
    LINES
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|line| line["case"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

pub(super) fn js(value: &Value) -> JsValue {
    js::parse(&value.to_string()).unwrap()
}

pub(super) fn tokens() -> Vec<TokenConfig> {
    let strk = case("parties")["strk"].as_str().unwrap().to_string();
    vec![TokenConfig {
        id: format!("SN_MAIN:STRK:{strk}"),
        network: NetworkId::Mainnet,
        address: strk,
        symbol: "STRK".into(),
        name: "Starknet Token".into(),
        decimals: 18,
    }]
}

#[test]
fn the_typed_data_review_is_the_extensions() {
    let line = case("typed-review");
    let scope = &line["scope"];
    let tokens = tokens();
    let scope = Scope {
        account: felt::parse(scope["accountAddress"].as_str().unwrap()).unwrap(),
        network: NetworkId::Mainnet,
        pool: felt::parse(scope["poolAddress"].as_str().unwrap()).unwrap(),
        tokens: &tokens,
    };
    let now = line["nowSeconds"].as_u64().unwrap();
    let verdicts = line["verdicts"].as_array().unwrap();
    for verdict in verdicts {
        let name = verdict["name"].as_str().unwrap();
        let hash = felt::parse(verdict["messageHash"].as_str().unwrap()).unwrap();
        let got = review(&js(&verdict["typedData"]), &hash, now, &scope)
            .map(|review| serde_json::json!({"lines": review.lines, "title": review.title}));
        assert_eq!(got.unwrap_or(Value::Null), verdict["review"], "{name}");
    }
    assert_eq!(verdicts.len(), 11);
}
