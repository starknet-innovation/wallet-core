//! A node's own refusal of a write or a fee estimate (the extension's
//! `packages/platform/starknet/src/rpc/node-rejection.ts`, audit A12).
//!
//! The JSON-RPC error's `message` is untrusted node text. Only a short sentence naming one of the
//! node's own limits (calldata, data length, L2 gas, resource bounds, balance, nonce, minimum fee,
//! replacement) is kept, so it can be shown as "The network rejected this transaction: …". The
//! error's `data` is never read: it carries contract-written revert text. Anything else is `None`
//! and the caller keeps its fixed failure.

use crate::js::num::{is_js_whitespace, js_trim, utf16_len};

const PREFIX: &str = "The network rejected this transaction: ";

/// `NETWORK_REJECTION_MESSAGE_MAX` less the prefix and the full stop
/// [`network_rejection_message`] may add, in UTF-16 units.
const REASON_MAX: usize = 300 - 39 - 1;

// `NODE_SIDE_REASON`. The patterns are ASCII, and JavaScript's `/i` (no `u` flag) never folds a
// non-ASCII letter onto an ASCII one, so an ASCII-lowercased match is the same test.
const NODE_SIDE_REASONS: [&str; 10] = [
    "calldata length exceeded",
    "exceeded the maximum data length",
    "max data length",
    "l2 gas",
    "resource bounds",
    "insufficient balance",
    "insufficient account balance",
    "invalid transaction nonce",
    "fee below minimum",
    "replacement transaction underpriced",
];

/// `nodeRejectionReason` over the JSON-RPC error's `message`: the node's sentence with its
/// whitespace collapsed, or `None` when it is empty, longer than the bound, names no node limit,
/// or carries a request dump (`RPC:`, "with params") or a URL.
pub fn node_rejection_reason(message: &str) -> Option<String> {
    let text = message
        .split(is_js_whitespace)
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() || utf16_len(&text) > REASON_MAX {
        return None;
    }
    let folded = text.to_ascii_lowercase();
    let dump = folded.starts_with("rpc:")
        || folded.contains("with params")
        || folded.contains("http://")
        || folded.contains("https://");
    (!dump && NODE_SIDE_REASONS.iter().any(|p| folded.contains(p))).then_some(text)
}

/// `networkRejectionMessage`: the sentence fee review and submit show for a reason, ended with a
/// full stop unless it already ends in one, `!` or `?`.
pub fn network_rejection_message(reason: &str) -> String {
    let text = js_trim(reason);
    let stop = if text.ends_with(['.', '!', '?']) {
        ""
    } else {
        "."
    };
    format!("{PREFIX}{text}{stop}")
}

#[cfg(test)]
#[path = "node_rejection_tests.rs"]
mod tests;
