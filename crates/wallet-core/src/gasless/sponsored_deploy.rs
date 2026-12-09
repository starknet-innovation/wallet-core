//! Sponsored account deployment over SNIP-29 (`fee_mode: sponsored`), sans-IO: the extension's
//! `privacy/src/paymaster/sponsored-deploy.ts` and `sponsored-deploy-rpc.ts`. A sponsor (the
//! wallet gateway's relay) deploys a new account's class through the Universal Deployer with
//! deployer zero, so the contract lands at the address a DEPLOY_ACCOUNT would give it. Nothing
//! is signed and the person pays nothing: the wallet's guarantee is that the data it sends
//! reproduces the stored address, that a quote echoing anything else is refused, and that it
//! broadcasts its own frozen copy, never the relay's.
//!
//! The core builds the two requests ([`Relay::quote_request`], [`Relay::execute_request`]),
//! classifies one HTTP answer ([`classify`]) and judges it as a quote ([`judge_quote`]) or a
//! broadcast ([`judge_execute`]). Which classes are sponsored, the relay URL and the JSON-RPC id
//! are the wallet's ([`SponsoredClass`], [`Relay`]; Bramble's are `bramble-core`'s
//! `sponsored_deploy`). Every answer is untrusted.

use serde_json::{json, Value};

use super::request::deployment_body;
use crate::js::json::{self as js, JsValue};
use crate::portfolio::wire::{HttpHeader, HttpMethod, HttpOutcome, HttpRequest};
use crate::send::sign::Deployment;
use crate::{felt, Felt};

/// How a sponsored class's constructor calldata is laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConstructorShape {
    /// OpenZeppelin AccountUpgradeable 3.0: `[public_key]`.
    OpenZeppelin,
    /// Argent 0.4.0 and its Xverse build: `[0x0, public_key, 0x1]` (a Starknet signer, no
    /// guardian).
    Argent,
}

/// One class the sponsor deploys, and the constructor it must carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SponsoredClass {
    pub class_hash: Felt,
    pub shape: ConstructorShape,
}

impl ConstructorShape {
    fn accepts(self, calldata: &[Felt]) -> bool {
        match (self, calldata) {
            (Self::OpenZeppelin, [key]) => *key != Felt::ZERO,
            (Self::Argent, [signer, key, guardian]) => {
                *signer == Felt::ZERO && *key != Felt::ZERO && *guardian == Felt::ONE
            }
            _ => false,
        }
    }
}

/// `isSponsorableAccountClass`: whether `class_hash` is one the sponsor takes.
pub fn sponsorable_class(classes: &[SponsoredClass], class_hash: &Felt) -> bool {
    classes.iter().any(|class| class.class_hash == *class_hash)
}

/// `isSponsorableDeployment`: an accepted class with that class's constructor calldata.
pub fn sponsorable(classes: &[SponsoredClass], deployment: &Deployment) -> bool {
    classes.iter().any(|class| {
        class.class_hash == deployment.class_hash
            && class.shape.accepts(&deployment.constructor_calldata)
    })
}

/// One network's sponsor relay, as the wallet configures it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relay<'a> {
    pub url: &'a str,
    /// The JSON-RPC id every request sends and every answer must echo.
    pub rpc_id: &'a str,
    pub deadline_ms: u64,
    pub max_body_bytes: u64,
}

/// `sponsoredDeploymentData`: the deployment the relay is asked to deploy, or `None` unless its
/// class, salt and constructor calldata reproduce `address` with deployer zero. The data the
/// requests carry; build it once and send the same value to the quote and the broadcast.
pub fn deployment_data(address: &Felt, deployment: &Deployment) -> Option<Value> {
    (*address != Felt::ZERO).then_some(())?;
    deployment_body(deployment, address)
}

impl Relay<'_> {
    fn post(&self, method: &str, data: &Value) -> HttpRequest {
        let body = json!({
            "id": self.rpc_id,
            "jsonrpc": "2.0",
            "method": method,
            "params": {
                "parameters": { "fee_mode": { "mode": "sponsored" }, "version": "0x1" },
                "transaction": { "deployment": data, "type": "deploy" },
            },
        });
        HttpRequest {
            method: HttpMethod::Post,
            url: self.url.into(),
            headers: vec![HttpHeader {
                name: "content-type".into(),
                value: "application/json".into(),
            }],
            body: Some(body.to_string()),
            max_body_bytes: self.max_body_bytes,
            deadline_ms: self.deadline_ms,
        }
    }

    /// `paymaster_buildTransaction` for `data` (from [`deployment_data`]). Sends no transaction.
    pub fn quote_request(&self, data: &Value) -> HttpRequest {
        self.post("paymaster_buildTransaction", data)
    }

    /// `paymaster_executeTransaction` for the same `data` a quote accepted: the wallet's own
    /// frozen copy. The host sends it once, with no retry.
    pub fn execute_request(&self, data: &Value) -> HttpRequest {
        self.post("paymaster_executeTransaction", data)
    }
}

/// One classified relay answer (`SponsoredRelayAnswer`).
#[derive(Debug, Clone, PartialEq)]
pub enum RelayAnswer {
    /// Nothing says whether anything was sent.
    Lost,
    /// The relay's own clean JSON-RPC error; its message, untrusted, compared only with known
    /// codes and never shown.
    Refused(String),
    Result(JsValue),
}

// `isRpcError`: an integer `code` and a string `message`.
fn rpc_error(value: &JsValue) -> Option<&str> {
    let code = value.as_object().and(value.get("code"))?.as_f64()?;
    (code.is_finite() && code.fract() == 0.0).then_some(())?;
    value.get("message")?.as_str()
}

fn only(value: &JsValue, keys: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|entries| entries.iter().all(|(key, _)| keys.contains(&key.as_str())))
}

/// `classifySponsoredRelayAnswer` over what the host saw: a 5xx, a transport failure, an
/// oversized or unreadable body, and any envelope but this request's JSON-RPC 2.0 are lost; a
/// clean error with no result is a refusal at any status below 500; a result is one only on 2xx.
pub fn classify(relay: &Relay<'_>, outcome: &HttpOutcome) -> RelayAnswer {
    let body = match &outcome.body {
        Some(body) if outcome.status < 500 && body.len() as u64 <= relay.max_body_bytes => body,
        _ => return RelayAnswer::Lost,
    };
    let Some(envelope) = js::parse(&js::decode_utf8(body)) else {
        return RelayAnswer::Lost;
    };
    if !only(&envelope, &["error", "id", "jsonrpc", "result"])
        || envelope.get("jsonrpc").and_then(JsValue::as_str) != Some("2.0")
        || envelope.get("id").and_then(JsValue::as_str) != Some(relay.rpc_id)
    {
        return RelayAnswer::Lost;
    }
    let result = envelope.get("result");
    if let Some(error) = envelope.get("error") {
        return match (rpc_error(error), result) {
            (Some(message), None) => RelayAnswer::Refused(message.into()),
            _ => RelayAnswer::Lost,
        };
    }
    match result {
        Some(result) if (200..300).contains(&outcome.status) => RelayAnswer::Result(result.clone()),
        _ => RelayAnswer::Lost,
    }
}

/// What a quote answer means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuoteVerdict {
    /// The relay echoed the exact deployment under sponsored parameters: broadcast the wallet's
    /// own copy.
    Sponsored,
    /// The relay's own refusal and its reason (a diagnostic; only a known code sets a window).
    Refused(String),
    /// Anything else, a switched-off gateway's `404` included: no sponsor, nothing sent.
    Unavailable,
}

// A felt the echo carries: `isStarkFieldElement` (strict lowercase hex), compared by value.
fn same_felt(value: Option<&JsValue>, wanted: &Value) -> bool {
    let wanted = wanted.as_str().and_then(felt::parse);
    value
        .and_then(JsValue::as_str)
        .and_then(felt::parse)
        .is_some_and(|value| Some(value) == wanted)
}

// `isSameDeployment`: field for field, felts by value, calldata length exact, version 1 or
// "0x1", and `sigdata` absent, null or empty.
fn same_deployment(echo: &JsValue, data: &Value) -> bool {
    let version = echo.get("version");
    let sigdata_empty = match echo.get("sigdata") {
        None | Some(JsValue::Null) => true,
        Some(sigdata) => sigdata.as_array().is_some_and(<[_]>::is_empty),
    };
    let calldata = (echo.get("calldata").and_then(JsValue::as_array))
        .zip(data["calldata"].as_array())
        .is_some_and(|(echoed, sent)| {
            echoed.len() == sent.len()
                && echoed
                    .iter()
                    .zip(sent)
                    .all(|(echoed, sent)| same_felt(Some(echoed), sent))
        });
    only(
        echo,
        &[
            "address",
            "calldata",
            "class_hash",
            "salt",
            "sigdata",
            "version",
        ],
    ) && (version == Some(&JsValue::Number(1.0))
        || version.and_then(JsValue::as_str) == Some("0x1"))
        && sigdata_empty
        && ["address", "class_hash", "salt"]
            .iter()
            .all(|key| same_felt(echo.get(key), &data[*key]))
        && calldata
}

// `isSponsoredParameters`: still sponsored, version 0x1, no time bounds, tip absent or normal.
fn sponsored_parameters(parameters: &JsValue) -> bool {
    let Some(mode) = parameters.get("fee_mode") else {
        return false;
    };
    only(parameters, &["fee_mode", "time_bounds", "version"])
        && parameters.get("version").and_then(JsValue::as_str) == Some("0x1")
        && matches!(parameters.get("time_bounds"), None | Some(JsValue::Null))
        && only(mode, &["mode", "tip"])
        && mode.get("mode").and_then(JsValue::as_str) == Some("sponsored")
        && mode
            .get("tip")
            .is_none_or(|tip| tip.as_str() == Some("normal"))
}

const FEE_KEYS: [&str; 5] = [
    "estimated_fee_in_gas_token",
    "estimated_fee_in_strk",
    "gas_token_price_in_strk",
    "suggested_max_fee_in_gas_token",
    "suggested_max_fee_in_strk",
];

// `isInformationalFee`: absent, or only the five keys, each a felt string. Never shown.
fn informational_fee(fee: Option<&JsValue>) -> bool {
    let Some(fee) = fee else {
        return true;
    };
    only(fee, &FEE_KEYS)
        && fee.as_object().is_some_and(|entries| {
            entries
                .iter()
                .all(|(_, value)| value.as_str().and_then(felt::parse).is_some())
        })
}

/// `quoteSponsoredDeploy`'s judge of one answer to the quote of `data`.
pub fn judge_quote(relay: &Relay<'_>, outcome: &HttpOutcome, data: &Value) -> QuoteVerdict {
    let result = match classify(relay, outcome) {
        RelayAnswer::Refused(reason) => return QuoteVerdict::Refused(reason),
        RelayAnswer::Lost => return QuoteVerdict::Unavailable,
        RelayAnswer::Result(result) => result,
    };
    let sponsored = only(&result, &["deployment", "fee", "parameters", "type"])
        && result.get("type").and_then(JsValue::as_str) == Some("deploy")
        && result
            .get("deployment")
            .is_some_and(|echo| same_deployment(echo, data))
        && result.get("parameters").is_some_and(sponsored_parameters)
        && informational_fee(result.get("fee"));
    if sponsored {
        QuoteVerdict::Sponsored
    } else {
        QuoteVerdict::Unavailable
    }
}

/// What a broadcast answer means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecuteVerdict {
    /// The relay's hash: its claim, never proof that this account is deployed.
    Hash(Felt),
    /// The relay's own refusal: nothing was sent.
    Refused(String),
    /// Anything else may have deployed: hold, and never retry blind.
    Indeterminate,
}

/// `submitSponsoredDeploy`'s judge of one broadcast answer. The host's check that the wallet is
/// still unlocked before the request leaves ("wallet locked") is the caller's.
pub fn judge_execute(relay: &Relay<'_>, outcome: &HttpOutcome) -> ExecuteVerdict {
    match classify(relay, outcome) {
        RelayAnswer::Refused(reason) => ExecuteVerdict::Refused(reason),
        RelayAnswer::Lost => ExecuteVerdict::Indeterminate,
        RelayAnswer::Result(result) => result
            .get("transaction_hash")
            .filter(|_| result.as_object().is_some())
            .and_then(JsValue::as_str)
            .and_then(felt::parse_non_zero)
            .map_or(ExecuteVerdict::Indeterminate, ExecuteVerdict::Hash),
    }
}

#[cfg(test)]
#[path = "sponsored_deploy_tests.rs"]
mod tests;
