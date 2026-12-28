//! The RPC history scan (`history/tx-history-scan.ts collectTransactionHistory` and
//! `tx-history.ts decodeTransferEvent`) as a sans-IO step machine: `starknet_blockNumber`, then
//! for each tracked token a one-event probe that learns its Transfer layout, then its reads of
//! up to three 100-event pages over the last 200 000 blocks (re-read over the last 20 000 when
//! that overflows): two key-filtered reads (outgoing, incoming) for an indexed token, one
//! selector-only read for a legacy (Cairo 0) token, whose `from`/`to` are in `data` (Sherlock
//! 223). A token's rows count only once all its reads succeeded. Then one
//! `starknet_getBlockWithTxHashes` per distinct block for the timestamps.
//!
//! Departure: the extension reads one token at a time; the scan reads `TOKEN_CONCURRENCY` tokens
//! side by side (`events/lane.rs`), since none depends on another. The rows are the same: they
//! are ranked in token order whatever order the replies came in.
//!
//! Failover (design §3.9): `accept` reports `Transport` when the endpoint failed; the host then
//! calls `restart` and replays the whole scan on the next chain-id-verified endpoint, exactly as
//! `withRpcFallback` reruns `collectTransactionHistory`.

use serde_json::json;

use super::activity::{ActivityEntry, DecodedTransfer};
use super::explorer::{account_id_address, is_account_id_for_network};
use crate::js::felt::{canonical_felt, is_non_zero_felt};
use crate::js::json::JsValue;
use crate::js::num::is_safe_integer;
use crate::portfolio::model::TokenConfig;
use crate::portfolio::wire::{classify, rpc_call, Reply, RpcReply, RpcRequest};
use crate::{Error, NetworkId};

mod dating;
mod lane;

use lane::{Lane, LaneStep, Window};

const MAX_EVENT_PAGES: usize = 3;
const EVENT_CHUNK_SIZE: u64 = 100;
const HISTORY_BLOCK_WINDOW: u64 = 200_000;
const HISTORY_RECENT_STRIDE: u64 = 20_000;
/// Tokens read at once, as many calls as the host sends together.
const TOKEN_CONCURRENCY: usize = 4;
const BLOCK_TIMESTAMP_CONCURRENCY: usize = 4;
/// A continuation token longer than this (serialised) is treated as a malformed answer.
pub(crate) const MAX_CONTINUATION_BYTES: usize = 4_096;

/// What the host does after handing a reply to `accept`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanStep {
    /// Keep going: ask `next_calls` again (empty means `finish`).
    Continue,
    /// This endpoint failed at transport level: `restart` on the next endpoint, or, when none is
    /// left, mark history unavailable.
    Transport,
}

#[derive(Debug, Clone)]
enum Phase {
    Latest,
    /// The tokens being read, and the first one no lane has taken.
    Tokens {
        lanes: Vec<Lane>,
        next: usize,
    },
    Timestamps {
        blocks: Vec<u64>,
        next: usize,
        times: Vec<(u64, Option<f64>)>,
    },
    RestartRequired,
    Done(Vec<ActivityEntry>),
}

#[derive(Debug)]
struct Scan {
    phase: Phase,
    latest: u64,
    from_block: u64,
    collected: Vec<(DecodedTransfer, usize)>,
    ranked: Vec<(DecodedTransfer, usize)>,
    /// Each unanswered call's id, with its token index or block number.
    outstanding: Vec<(u64, u64)>,
    next_id: u64,
    first_id: u64,
}

/// One account's on-chain history scan on one network. A wallet that shares one across threads
/// wraps it in its own lock.
#[derive(Debug)]
pub struct HistoryScan {
    account_id: String,
    account: String,
    network: NetworkId,
    tokens: Vec<TokenConfig>,
    scan: Scan,
}

fn fresh_scan(first_id: u64) -> Scan {
    Scan {
        phase: Phase::Latest,
        latest: 0,
        from_block: 0,
        collected: Vec::new(),
        ranked: Vec::new(),
        outstanding: Vec::new(),
        next_id: first_id,
        first_id,
    }
}

impl HistoryScan {
    // Runs `step` over the scan state beside the scan's fixed inputs.
    fn with_scan<T>(&mut self, step: impl FnOnce(&Self, &mut Scan) -> T) -> T {
        let mut scan = std::mem::replace(&mut self.scan, fresh_scan(1));
        let out = step(self, &mut scan);
        self.scan = scan;
        out
    }

    fn scannable(&self, index: usize) -> bool {
        canonical_felt(&self.tokens[index].address).is_some_and(|a| is_non_zero_felt(&a))
    }

    // Gives waiting scannable tokens the free lanes; the timestamp phase when none is left.
    fn fill_lanes(&self, scan: &mut Scan) {
        let Phase::Tokens { lanes, next } = &mut scan.phase else {
            return;
        };
        while lanes.len() < TOKEN_CONCURRENCY && *next < self.tokens.len() {
            if self.scannable(*next) {
                lanes.push(Lane::new(*next));
            }
            *next += 1;
        }
        if lanes.is_empty() {
            self.rank(scan);
        }
    }

    // Hands a reply to the lane reading `token`; `false` is a transport-class failure.
    fn accept_token(&self, scan: &mut Scan, token: usize, reply: &Reply) -> bool {
        let Phase::Tokens { lanes, .. } = &mut scan.phase else {
            return false;
        };
        let Some(at) = lanes.iter().position(|lane| lane.token == token) else {
            return false;
        };
        match lanes[at].accept(reply, &self.account) {
            LaneStep::More => return true,
            LaneStep::Transport => return false,
            LaneStep::Skipped => {}
            LaneStep::Read(rows) => scan
                .collected
                .extend(rows.into_iter().map(|row| (row, token))),
        }
        lanes.remove(at);
        self.fill_lanes(scan);
        true
    }
}

impl HistoryScan {
    /// A scan for `account_id` (from `activity_account_id`) over the tracked tokens.
    pub fn new(
        account_id: String,
        network: NetworkId,
        tracked: Vec<TokenConfig>,
    ) -> Result<Self, Error> {
        if !is_account_id_for_network(&account_id, network) {
            return Err(Error::invalid(
                "History account id does not belong to the network",
            ));
        }
        let account = canonical_felt(account_id_address(&account_id)).unwrap_or_default();
        let tokens: Vec<TokenConfig> = tracked
            .into_iter()
            .filter(|t| t.network == network)
            .collect();
        let mut this = Self {
            account_id,
            account,
            network,
            tokens,
            scan: fresh_scan(1),
        };
        if this.tokens.is_empty() {
            this.scan.phase = Phase::Done(Vec::new());
        }
        Ok(this)
    }

    /// The calls to send now (one per token being read or block being dated, up to four); empty when
    /// the scan is waiting for replies, needs a restart, or is done.
    pub fn next_calls(&mut self) -> Vec<RpcRequest> {
        self.with_scan(Self::next_calls_in)
    }

    fn next_calls_in(&self, scan: &mut Scan) -> Vec<RpcRequest> {
        if !scan.outstanding.is_empty() {
            return Vec::new();
        }
        let mut calls = Vec::new();
        let take_id = |scan: &mut Scan, purpose: u64| {
            let id = scan.next_id;
            scan.next_id += 1;
            scan.outstanding.push((id, purpose));
            id
        };
        match &scan.phase {
            Phase::Latest => {
                let id = take_id(scan, 0);
                calls.push(rpc_call(id, "starknet_blockNumber", json!([])));
            }
            Phase::Tokens { lanes, .. } => {
                let window = Window {
                    from: scan.from_block,
                    latest: scan.latest,
                };
                let asks: Vec<_> = lanes
                    .iter()
                    .map(|lane| {
                        let address = &self.tokens[lane.token].address;
                        (lane.token, lane.filter(address, &self.account, window))
                    })
                    .collect();
                for (token, filter) in asks {
                    let id = take_id(scan, token as u64);
                    if let Some(filter) = filter {
                        let params = json!({ "filter": filter });
                        calls.push(rpc_call(id, "starknet_getEvents", params));
                    }
                }
            }
            Phase::Timestamps { blocks, next, .. } => {
                let undated = blocks.iter().skip(*next).take(BLOCK_TIMESTAMP_CONCURRENCY);
                for block in undated.copied().collect::<Vec<u64>>() {
                    let id = take_id(scan, block);
                    calls.push(rpc_call(
                        id,
                        "starknet_getBlockWithTxHashes",
                        json!({ "block_id": { "block_number": block } }),
                    ));
                }
                if let Phase::Timestamps { next, .. } = &mut scan.phase {
                    *next += calls.len();
                }
            }
            Phase::RestartRequired | Phase::Done(_) => {}
        }
        calls
    }

    /// Judges one reply. A node error skips that token, dropping the rows its earlier reads found
    /// (or leaves that block undated).
    pub fn accept(&mut self, reply: RpcReply) -> ScanStep {
        if (1..self.scan.first_id).contains(&reply.id) {
            return ScanStep::Continue;
        }
        let result = self.with_scan(|this, scan| this.accept_in(scan, reply));
        if result == ScanStep::Transport && !matches!(self.scan.phase, Phase::Done(_)) {
            self.scan.phase = Phase::RestartRequired;
            self.scan.outstanding.clear();
        }
        result
    }

    fn accept_in(&self, scan: &mut Scan, reply: RpcReply) -> ScanStep {
        let Some(index) = scan.outstanding.iter().position(|(id, _)| *id == reply.id) else {
            return ScanStep::Transport;
        };
        let (id, purpose) = scan.outstanding.remove(index);
        let judged = classify(&reply, id);
        if judged == Reply::Transport {
            return ScanStep::Transport;
        }
        match &scan.phase {
            Phase::Latest => {
                let latest = match &judged {
                    Reply::Result(JsValue::Number(n)) if is_safe_integer(*n) && *n >= 0.0 => {
                        *n as u64
                    }
                    _ => return ScanStep::Transport,
                };
                scan.latest = latest;
                scan.from_block = latest.saturating_sub(HISTORY_BLOCK_WINDOW);
                scan.phase = Phase::Tokens {
                    lanes: Vec::new(),
                    next: 0,
                };
                self.fill_lanes(scan);
            }
            Phase::Tokens { .. } => {
                if !self.accept_token(scan, purpose as usize, &judged) {
                    return ScanStep::Transport;
                }
            }
            Phase::Timestamps { .. } => {
                let seconds = match &judged {
                    Reply::Result(JsValue::Null) => return ScanStep::Transport,
                    Reply::Result(block) => block.get("timestamp").and_then(JsValue::as_f64),
                    _ => None,
                };
                if let Phase::Timestamps { times, .. } = &mut scan.phase {
                    times.push((purpose, seconds));
                }
                self.finish_if_dated(scan);
            }
            Phase::RestartRequired | Phase::Done(_) => return ScanStep::Transport,
        }
        ScanStep::Continue
    }

    /// Discards all progress so the scan replays from `starknet_blockNumber` on another endpoint.
    pub fn restart(&mut self) {
        self.scan = fresh_scan(self.scan.next_id);
        if self.tokens.is_empty() {
            self.scan.phase = Phase::Done(Vec::new());
        }
    }

    /// The dated rows (at most 25, newest block first), once every call has been answered.
    pub fn finish(&self) -> Result<Vec<ActivityEntry>, Error> {
        match &self.scan.phase {
            Phase::Done(entries) => Ok(entries.clone()),
            _ => Err(Error::rpc("history scan is not finished")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_scan_ignores_a_late_reply_after_restart() {
        let network = NetworkId::Sepolia;
        let token = TokenConfig {
            id: "token".into(),
            network,
            address: "0xcd".into(),
            symbol: "T".into(),
            name: "Token".into(),
            decimals: 18,
        };
        let mut scan = HistoryScan::new("SN_SEPOLIA:0xab".into(), network, vec![token]).unwrap();
        let old = scan.next_calls().remove(0);
        assert_eq!(
            scan.accept(RpcReply {
                id: old.id,
                status: 0,
                body: None
            }),
            ScanStep::Transport
        );
        assert!(scan.next_calls().is_empty());
        scan.restart();
        let current = scan.next_calls().remove(0);
        assert!(current.id > old.id);
        let reply = |id| RpcReply {
            id,
            status: 200,
            body: Some(json!({ "jsonrpc": "2.0", "id": id, "result": 100 }).to_string()),
        };
        assert_eq!(scan.accept(reply(old.id)), ScanStep::Continue);
        assert!(scan.next_calls().is_empty());
        assert_eq!(scan.accept(reply(current.id)), ScanStep::Continue);
        assert_eq!(scan.next_calls().len(), 1);
    }

    /// Tokens are read side by side, yet rows keep token order within a block, and a token the
    /// node refuses is left out alone.
    #[test]
    fn tokens_are_read_together_and_ranked_in_token_order() {
        const ACCOUNT: &str = "0xab";
        let tokens = (0..6)
            .map(|at| TokenConfig {
                id: format!("token{at}"),
                network: NetworkId::Mainnet,
                address: format!("0xc{at}"),
                symbol: format!("T{at}"),
                name: "Token".into(),
                decimals: 0,
            })
            .collect();
        let mut scan =
            HistoryScan::new(format!("SN_MAIN:{ACCOUNT}"), NetworkId::Mainnet, tokens).unwrap();
        let mut rounds = Vec::new();
        loop {
            let mut calls = scan.next_calls();
            if calls.is_empty() {
                break;
            }
            rounds.push(calls.len());
            calls.reverse();
            for call in calls {
                let body: serde_json::Value = serde_json::from_str(&call.body).unwrap();
                let filter = &body["params"]["filter"];
                let answer = match body["method"].as_str().unwrap() {
                    "starknet_blockNumber" => json!({ "result": 100 }),
                    "starknet_getEvents" if filter["address"] == "0xc1" => {
                        json!({ "error": { "code": 24, "message": "x" } })
                    }
                    "starknet_getEvents" => {
                        let key = super::super::activity::TRANSFER_EVENT_KEY;
                        let sent = json!({ "keys": [key, ACCOUNT, "0x5"], "data": ["0x1", "0x0"],
                                "block_number": 9, "transaction_hash": filter["address"] });
                        json!({ "result": { "events": [sent] } })
                    }
                    _ => json!({ "result": { "timestamp": 1_700_000_000 } }),
                };
                let mut answer = answer;
                answer["jsonrpc"] = json!("2.0");
                answer["id"] = json!(call.id);
                let reply = RpcReply {
                    id: call.id,
                    status: 200,
                    body: Some(answer.to_string()),
                };
                assert_eq!(scan.accept(reply), ScanStep::Continue);
            }
        }
        let rows = scan.finish().unwrap();
        let hashes: Vec<&str> = rows.iter().map(|row| row.hash.as_str()).collect();
        assert_eq!(hashes, ["0xc0", "0xc2", "0xc3", "0xc4", "0xc5"]);
        assert_eq!(rounds, [1, 4, 4, 4, 2, 1, 1, 1]);
    }
}
