//! Sans-IO Starknet JSON-RPC. The core builds request bodies and judges responses; the host
//! moves the bytes with its platform HTTP stack, so TLS, proxies and certificate policy stay with
//! the operating system and no network code runs in Rust.
//!
//! Every response is untrusted: it must answer the request id it was sent under, and every
//! value is range-checked before it is interpreted. `Request` and `Response` are the host's
//! transport contract for the batched readers (the recovery scan): one body to POST, and the
//! reply it read.

use serde_json::{json, Value};

use crate::kms::NetworkId;
use crate::{felt, Error};

/// `starknet_keccak("balanceOf")`, checked against `kms::selector` in the tests.
const BALANCE_OF_SELECTOR: &str =
    "0x2e4263afad30923c891518314c3c95dbe830a16874e8abc5777a9a20b54c76e";
/// Longest response body the core will parse. Hosts stop reading a reply at this many bytes, so
/// an untrusted endpoint cannot make the app buffer an unbounded body before the core refuses it.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// One JSON-RPC body for the host to POST, with the largest reply the core will judge for it.
/// The host's transport stops reading and reports a transport failure past
/// `max_response_bytes`, so a hostile endpoint cannot make the app buffer an unbounded body
/// before the core's own size check runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub id: u64,
    pub body: String,
    pub max_response_bytes: u64,
    /// An advisory read the core can do without: when its POST fails (a timeout, a non-200
    /// status, a reply past `max_response_bytes`), the host answers it with an empty body instead
    /// of failing the batch, and the core judges that as no answer.
    pub optional: bool,
}

impl Request {
    /// A request whose reply is bounded by the core's default `MAX_RESPONSE_BYTES`.
    pub fn new(id: u64, body: String) -> Self {
        Self::bounded(id, body, MAX_RESPONSE_BYTES)
    }

    /// A request whose reply may be up to `max_bytes` (a class definition, for example).
    pub fn bounded(id: u64, body: String, max_bytes: usize) -> Self {
        Self {
            id,
            body,
            max_response_bytes: max_bytes as u64,
            optional: false,
        }
    }

    /// An advisory read whose transport failure the host answers with an empty body.
    pub fn optional(id: u64, body: String, max_bytes: usize) -> Self {
        Self {
            optional: true,
            ..Self::bounded(id, body, max_bytes)
        }
    }
}

/// A response body the host received for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub id: u64,
    pub body: String,
}

/// `GATEWAY_CODE_PATTERN`: a wallet gateway code is `^[a-z0-9_]{1,64}$`.
pub fn is_gateway_code(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// `gatewayErrorCode`: the code in the wallet gateway's own `{"error":"<code>"}` body, read the
/// same way for a gasless exchange and a broadcast. `None` for any other key or code shape.
pub fn gateway_error_code(body: &crate::js::json::JsValue) -> Option<&str> {
    let entries = body.as_object()?;
    if !entries.iter().all(|(key, _)| key == "error") {
        return None;
    }
    body.get("error")?
        .as_str()
        .filter(|code| is_gateway_code(code))
}

/// A JSON-RPC 2.0 request body.
pub fn envelope(id: u64, method: &str, params: Value) -> String {
    json!({ "id": id, "jsonrpc": "2.0", "method": method, "params": params }).to_string()
}

fn result(body: &str, id: u64) -> Result<Value, Error> {
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(Error::rpc("response too large"));
    }
    let value: Value = serde_json::from_str(body).map_err(|_| Error::rpc("malformed response"))?;
    if value.get("jsonrpc") != Some(&json!("2.0")) || value.get("id") != Some(&json!(id)) {
        return Err(Error::rpc("response does not answer this request"));
    }
    if value.get("error").is_some() {
        return Err(Error::rpc("node returned an error"));
    }
    value
        .get("result")
        .cloned()
        .ok_or_else(|| Error::rpc("response has no result"))
}

/// Body for `starknet_chainId`.
pub fn chain_id_request(id: u64) -> String {
    envelope(id, "starknet_chainId", json!([]))
}

/// Whether a `starknet_chainId` response names the expected network.
pub fn verify_chain_id(body: &str, id: u64, network: NetworkId) -> Result<bool, Error> {
    let reported = result(body, id)?;
    let reported = reported
        .as_str()
        .and_then(felt::parse)
        .ok_or_else(|| Error::rpc("bad chain id"))?;
    Ok(reported == network.chain_id())
}

/// Body for an ERC-20 `balanceOf(account)` call at the latest block.
pub fn balance_of_request(id: u64, token: &str, account: &str) -> Result<String, Error> {
    let token = felt::parse_non_zero(token).ok_or_else(|| Error::rpc("token is not an address"))?;
    let account =
        felt::parse_non_zero(account).ok_or_else(|| Error::rpc("account is not an address"))?;
    Ok(envelope(
        id,
        "starknet_call",
        json!({
            "block_id": "latest",
            "request": {
                "calldata": [felt::canonical(&account)],
                "contract_address": felt::canonical(&token),
                "entry_point_selector": BALANCE_OF_SELECTOR,
            },
        }),
    ))
}

fn limb(value: &Value) -> Result<u128, Error> {
    let text = value
        .as_str()
        .ok_or_else(|| Error::rpc("balance limb is not a string"))?;
    felt::parse(text).ok_or_else(|| Error::rpc("balance limb is not a felt"))?;
    u128::from_str_radix(text.trim_start_matches("0x"), 16)
        .map_err(|_| Error::rpc("balance limb exceeds u128"))
}

/// Parses a `balanceOf` response (`[low, high]` u256) into a base-10 integer string.
pub fn parse_balance_of(body: &str, id: u64) -> Result<String, Error> {
    let value = result(body, id)?;
    let limbs = value
        .as_array()
        .filter(|limbs| limbs.len() == 2)
        .ok_or_else(|| Error::rpc("balance is not a u256"))?;
    Ok(u256_to_decimal(limb(&limbs[0])?, limb(&limbs[1])?))
}

/// Base-10 spelling of the u256 `high * 2^128 + low`, no leading zeros.
pub fn u256_to_decimal(low: u128, high: u128) -> String {
    if high == 0 {
        return low.to_string();
    }
    // Four big-endian u64 limbs, repeatedly divided by 10^19.
    let mut limbs = [
        (high >> 64) as u64,
        high as u64,
        (low >> 64) as u64,
        low as u64,
    ];
    let mut chunks = Vec::new();
    while limbs.iter().any(|l| *l != 0) {
        let mut remainder: u128 = 0;
        for l in limbs.iter_mut() {
            let current = (remainder << 64) | u128::from(*l);
            *l = (current / 10_000_000_000_000_000_000) as u64;
            remainder = current % 10_000_000_000_000_000_000;
        }
        chunks.push(remainder as u64);
    }
    let mut out = chunks.pop().map(|c| c.to_string()).unwrap_or_default();
    for chunk in chunks.iter().rev() {
        out.push_str(&format!("{chunk:019}"));
    }
    out
}

/// Formats a base-10 base-unit amount for display, rounding down to `max_fraction` digits.
pub fn format_amount(raw: &str, decimals: u8, max_fraction: u8) -> Result<String, Error> {
    if raw.is_empty() || raw.len() > 78 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::invalid("amount is not a base-10 integer"));
    }
    Ok(format_digits(raw, decimals, max_fraction))
}

/// `format_amount` without its u256 length bound, for a sum JavaScript keeps as an unbounded
/// `bigint`; `raw` is base-10 digits.
pub(crate) fn format_digits(raw: &str, decimals: u8, max_fraction: u8) -> String {
    let digits = raw.trim_start_matches('0');
    let decimals = usize::from(decimals);
    let padded = format!("{digits:0>width$}", width = decimals + 1);
    let (whole, fraction) = padded.split_at(padded.len() - decimals);
    let fraction = fraction[..fraction.len().min(usize::from(max_fraction))].trim_end_matches('0');
    if fraction.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{fraction}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn balance_round_trip() {
        let body = r#"{"jsonrpc":"2.0","id":7,"result":["0xde0b6b3a7640000","0x0"]}"#;
        assert_eq!(parse_balance_of(body, 7).unwrap(), "1000000000000000000");
        assert!(parse_balance_of(body, 8).is_err(), "wrong id");
        let high = r#"{"jsonrpc":"2.0","id":1,"result":["0x0","0x1"]}"#;
        assert_eq!(
            parse_balance_of(high, 1).unwrap(),
            "340282366920938463463374607431768211456"
        );
        let max = format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":["0x{f}","0x{f}"]}}"#,
            f = "f".repeat(32)
        );
        assert_eq!(
            parse_balance_of(&max, 1).unwrap(),
            "115792089237316195423570985008687907853269984665640564039457584007913129639935"
        );
        let overflow = format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":["0x1{}","0x0"]}}"#,
            "0".repeat(32)
        );
        assert!(parse_balance_of(&overflow, 1).is_err());
        assert!(parse_balance_of(r#"{"jsonrpc":"2.0","id":1,"error":{}}"#, 1).is_err());
        let oversized = format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":["0x0","0x0"],"pad":"{}"}}"#,
            " ".repeat(MAX_RESPONSE_BYTES)
        );
        assert!(parse_balance_of(&oversized, 1).is_err());
    }

    #[test]
    fn formats_amounts() {
        assert_eq!(format_amount("1000000000000000000", 18, 4).unwrap(), "1");
        assert_eq!(
            format_amount("1234567890000000000", 18, 4).unwrap(),
            "1.2345"
        );
        assert_eq!(format_amount("5", 18, 4).unwrap(), "0");
        assert_eq!(format_amount("0", 18, 4).unwrap(), "0");
        assert!(format_amount("-1", 18, 4).is_err());
    }

    #[test]
    fn chain_id_is_checked() {
        let sepolia = r#"{"jsonrpc":"2.0","id":2,"result":"0x534e5f5345504f4c4941"}"#;
        assert!(verify_chain_id(sepolia, 2, NetworkId::Sepolia).unwrap());
        assert!(!verify_chain_id(sepolia, 2, NetworkId::Mainnet).unwrap());
    }

    #[test]
    fn selector_is_starknet_keccak() {
        assert_eq!(
            crate::felt::canonical(&crate::kms::selector("balanceOf")),
            BALANCE_OF_SELECTOR
        );
    }
}
