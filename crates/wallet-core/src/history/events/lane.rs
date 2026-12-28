//! One token's reads in the scan, split from `events.rs`: the layout probe, then the event pages
//! of each filter. Tokens are independent, so the scan runs a few lanes at once.

use serde_json::{json, Value};

use super::{EVENT_CHUNK_SIZE, HISTORY_RECENT_STRIDE, MAX_CONTINUATION_BYTES, MAX_EVENT_PAGES};
use crate::history::activity::{decode_transfer_event, DecodedTransfer, TRANSFER_EVENT_KEY};
use crate::js::json::JsValue;
use crate::portfolio::wire::Reply;

#[derive(Debug, Clone)]
enum Step {
    /// `emitsLegacyTransfers`: one Transfer event of the token, to learn its layout.
    Probe,
    Events {
        /// A legacy token is read with the selector alone, so it has one filter.
        legacy: bool,
        filter: usize,
        recent: bool,
        page: usize,
        continuation: Option<JsValue>,
    },
}

/// The blocks a scan reads.
#[derive(Debug, Clone, Copy)]
pub(super) struct Window {
    pub(super) from: u64,
    pub(super) latest: u64,
}

/// Where a token stands after a reply.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum LaneStep {
    /// Ask its next call.
    More,
    /// Every read succeeded: its transfers.
    Read(Vec<DecodedTransfer>),
    /// The node refused a read, or did not answer with a page: the token is left out.
    Skipped,
    Transport,
}

#[derive(Debug, Clone)]
pub(super) struct Lane {
    pub(super) token: usize,
    step: Step,
    /// Rows from finished filters, counted only if all the token's reads succeed.
    kept: Vec<DecodedTransfer>,
    /// The current filter's pages.
    buffer: Vec<DecodedTransfer>,
}

const fn first_page(legacy: bool, filter: usize) -> Step {
    Step::Events {
        legacy,
        filter,
        recent: false,
        page: 0,
        continuation: None,
    }
}

// `Some(legacy)`, or `None` for a non-page answer (the extension then skips the token).
fn probed_layout(result: &JsValue) -> Option<bool> {
    let first = match result.get("events") {
        None | Some(JsValue::Null) => None,
        Some(JsValue::Array(events)) => events.first(),
        Some(_) => return None,
    };
    match first {
        None => Some(false),
        Some(event) => Some(event.get("keys")?.as_array()?.len() < 3),
    }
}

impl Lane {
    pub(super) fn new(token: usize) -> Self {
        Self {
            token,
            step: Step::Probe,
            kept: Vec::new(),
            buffer: Vec::new(),
        }
    }

    /// The `starknet_getEvents` filter to ask next for the token at `address`.
    pub(super) fn filter(&self, address: &str, account: &str, window: Window) -> Option<Value> {
        let (size, from, keys, next) = match &self.step {
            Step::Probe => (1, window.from, json!([[TRANSFER_EVENT_KEY]]), &None),
            Step::Events {
                legacy,
                filter,
                recent,
                continuation,
                ..
            } => {
                let keys = match (*legacy, *filter) {
                    (true, _) => json!([[TRANSFER_EVENT_KEY]]),
                    (false, 0) => json!([[TRANSFER_EVENT_KEY], [account]]),
                    (false, _) => json!([[TRANSFER_EVENT_KEY], [], [account]]),
                };
                let recent_from = window.latest.saturating_sub(HISTORY_RECENT_STRIDE);
                let from = if *recent {
                    window.from.max(recent_from)
                } else {
                    window.from
                };
                (EVENT_CHUNK_SIZE, from, keys, continuation)
            }
        };
        let mut filter = json!({
            "address": address,
            "chunk_size": size,
            "from_block": { "block_number": from },
            "keys": keys,
            "to_block": { "block_number": window.latest },
        });
        if let Some(token) = next {
            filter["continuation_token"] = serde_json::from_str(&token.to_json()).ok()?;
        }
        Some(filter)
    }

    /// Judges the reply to the lane's last call.
    pub(super) fn accept(&mut self, reply: &Reply, account: &str) -> LaneStep {
        let result = match reply {
            Reply::Result(JsValue::Null) | Reply::Transport => return LaneStep::Transport,
            Reply::Result(result) => result,
            Reply::Semantic => return LaneStep::Skipped,
        };
        if matches!(self.step, Step::Probe) {
            return match probed_layout(result) {
                Some(legacy) => {
                    self.step = first_page(legacy, 0);
                    LaneStep::More
                }
                None => LaneStep::Skipped,
            };
        }
        self.accept_page(result, account)
            .unwrap_or(LaneStep::Transport)
    }

    // Applies one events page; `None` is a transport-class failure.
    fn accept_page(&mut self, result: &JsValue, account: &str) -> Option<LaneStep> {
        let Step::Events {
            legacy,
            filter,
            recent,
            page,
            continuation,
        } = &mut self.step
        else {
            return None;
        };
        match result.get("events") {
            None | Some(JsValue::Null) | Some(JsValue::String(_)) => {}
            Some(JsValue::Array(events)) => {
                for event in events {
                    if matches!(event, JsValue::Null) {
                        return None;
                    }
                    self.buffer.extend(decode_transfer_event(event, account));
                }
            }
            Some(_) => return None,
        }
        *page += 1;
        if let Some(next) = result.get("continuation_token").cloned() {
            if next.to_json().len() > MAX_CONTINUATION_BYTES {
                return None;
            }
            if *page < MAX_EVENT_PAGES {
                *continuation = Some(next);
                return Some(LaneStep::More);
            }
            if !*recent {
                *recent = true;
                *page = 0;
                *continuation = None;
                self.buffer.clear();
                return Some(LaneStep::More);
            }
        }
        self.kept.append(&mut self.buffer);
        if !*legacy && *filter == 0 {
            self.step = first_page(false, 1);
            return Some(LaneStep::More);
        }
        Some(LaneStep::Read(std::mem::take(&mut self.kept)))
    }
}
