//! Sans-IO `SignerLinked` read, mirroring `getArgentMultisigSignerPublicKeys`
//! (`packages/features/multisig/src/chain.ts`): the signer keys and the non-Stark signer kinds an
//! Argent Multisig 0.2 account linked, recovered from its own accepted events. At one pinned
//! block (re-pinned on "Block not found", at most three attempts, as `withPinnedBlock`) it checks
//! the class, finds the deployment block by bisecting `starknet_getClassHashAt`
//! (`firstDeploymentBlock`), then pages `starknet_getEvents` from there to the pin.
//!
//! Every event is checked: a GUID outside the read set is ignored; a Stark key must derive to its
//! GUID; a scheme must be one Argent defines; two events for one GUID must agree. Any refusal,
//! malformed reply or failed request ends the read with nothing discovered, as
//! `discoverArgentSigners` treats a failed read. Everything is bounded: the bisection's steps,
//! the pages, and each reply's size.

use serde_json::{json, Value};
use starknet_types_core::felt::Felt;

use super::multisig::{signer_guid, ArgentMultisigClass};
use crate::js::felt::lenient_hex_felt;
use crate::kms::{self, NetworkId};
use crate::nostr::safe_non_negative_integer;
use crate::rpc::{envelope, Request};
use crate::send::judge::{self, Answer, ChainAnswer};
use crate::{felt, Error};

const PINNED_READ_ATTEMPTS: u32 = 3;
const CONTRACT_NOT_FOUND: i64 = 20;
const BLOCK_NOT_FOUND: i64 = 24;
/// The extension's `chunk_size`.
pub const EVENT_PAGE_SIZE: u64 = 100;
/// The extension refuses a history past this many pages ("…too large to verify").
pub const MAX_EVENT_PAGES: u32 = 256;
/// A page of 100 events: each well under 1 KiB as a node spells it.
pub const MAX_EVENT_PAGE_BYTES: usize = 256 * 1024;
/// A block number is a JavaScript safe integer, so the bisection ends within 53 steps.
const MAX_BISECTION_STEPS: u32 = 64;

/// `ArgentUnsupportedSigner["type"]`: an Argent signer scheme this wallet never signs for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedSignerKind {
    Secp256k1,
    Secp256r1,
    Eip191,
    Webauthn,
}

impl UnsupportedSignerKind {
    /// The `SignerLinked` discriminator of a scheme (`SIGNER_TYPES`); `0x0` is Stark.
    fn from_discriminator(value: &Felt) -> Option<Self> {
        Some(match u64::try_from(*value).ok()? {
            1 => Self::Secp256k1,
            2 => Self::Secp256r1,
            3 => Self::Eip191,
            4 => Self::Webauthn,
            _ => return None,
        })
    }
}

/// `ArgentUnsupportedSigner`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedSigner {
    pub guid: String,
    pub kind: UnsupportedSignerKind,
}

/// `ArgentSignerDiscovery`: linked Stark keys and other schemes, each in the read GUIDs' order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignerDiscovery {
    pub signer_public_keys: Vec<String>,
    pub unsupported_signers: Vec<UnsupportedSigner>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Linked {
    Stark(String),
    Other(UnsupportedSignerKind),
}

#[derive(Debug, Clone)]
struct Pin {
    attempt: u32,
    hash: String,
    number: u64,
}

#[derive(Debug, Clone)]
enum Phase {
    ChainId,
    Block {
        attempt: u32,
    },
    ClassHash {
        pin: Pin,
    },
    Bisect {
        pin: Pin,
        low: u64,
        high: u64,
        steps: u32,
    },
    Events {
        pin: Pin,
        from: u64,
        token: Option<String>,
        pages: u32,
    },
    Done,
}

/// Why a step ended the read: re-pin, or give up.
enum Stop {
    Repin,
    Fail,
}

/// Reads which keys and schemes `address` linked for `signer_guids`, at one pinned block.
#[derive(Debug, Clone)]
pub struct SignerLinkedRead {
    network: NetworkId,
    address: Felt,
    class: Felt,
    guids: Vec<String>,
    phase: Phase,
    next_id: u64,
    pending: Option<u64>,
    linked: Vec<Option<Linked>>,
    discovery: Option<SignerDiscovery>,
}

impl SignerLinkedRead {
    /// Starts a read of `address`, expecting `class`, for the chain's current `signer_guids`
    /// (1 to the class's limit, unique and non-zero), as an authority read returned them.
    pub fn new(
        network: NetworkId,
        address: &str,
        signer_guids: &[Felt],
        class: &ArgentMultisigClass,
    ) -> Result<Self, Error> {
        let address = felt::parse_non_zero(address)
            .ok_or_else(|| Error::invalid("Invalid Argent multisig address"))?;
        let guids: Vec<String> = signer_guids.iter().map(felt::canonical).collect();
        let unique = guids
            .iter()
            .enumerate()
            .all(|(index, guid)| !guids[..index].contains(guid));
        if guids.is_empty()
            || guids.len() > class.max_signers()
            || !unique
            || signer_guids.contains(&Felt::ZERO)
        {
            return Err(Error::invalid("Invalid Argent signer GUIDs"));
        }
        Ok(Self {
            network,
            address,
            class: class.hash(),
            linked: vec![None; guids.len()],
            guids,
            phase: Phase::ChainId,
            next_id: 1,
            pending: None,
            discovery: None,
        })
    }

    /// The network this read targets.
    pub fn network(&self) -> NetworkId {
        self.network
    }

    /// The canonical address this read targets.
    pub fn address(&self) -> String {
        felt::canonical(&self.address)
    }

    /// The canonical GUIDs this read was started for.
    pub fn signer_guids(&self) -> &[String] {
        &self.guids
    }

    /// What the read found, once it is over: empty when it failed, as `discoverArgentSigners`
    /// keeps a watched address useful when the history cannot be read.
    pub fn discovery(&self) -> Option<SignerDiscovery> {
        matches!(self.phase, Phase::Done).then(|| self.discovery.clone().unwrap_or_default())
    }

    /// Whether the read is over and the history was read to the end.
    pub fn completed(&self) -> bool {
        self.discovery.is_some()
    }

    fn class_at(&self, block_id: Value) -> (&'static str, Value, usize) {
        (
            "starknet_getClassHashAt",
            json!({ "block_id": block_id, "contract_address": felt::canonical(&self.address) }),
            crate::rpc::MAX_RESPONSE_BYTES,
        )
    }

    fn request_for(&self) -> Option<(&'static str, Value, usize)> {
        let small = crate::rpc::MAX_RESPONSE_BYTES;
        Some(match &self.phase {
            Phase::ChainId => ("starknet_chainId", json!([]), small),
            Phase::Block { .. } => ("starknet_blockHashAndNumber", json!([]), small),
            Phase::ClassHash { pin } => self.class_at(json!({ "block_hash": pin.hash })),
            Phase::Bisect { low, high, .. } => {
                self.class_at(json!({ "block_number": low + (high - low) / 2 }))
            }
            Phase::Events {
                pin, from, token, ..
            } => {
                let mut filter = json!({
                    "address": felt::canonical(&self.address),
                    "chunk_size": EVENT_PAGE_SIZE,
                    "from_block": { "block_number": from },
                    "keys": [[felt::canonical(&kms::selector("SignerLinked"))], self.guids],
                    "to_block": { "block_hash": pin.hash },
                });
                if let Some(token) = token {
                    filter["continuation_token"] = json!(token);
                }
                (
                    "starknet_getEvents",
                    json!({ "filter": filter }),
                    MAX_EVENT_PAGE_BYTES,
                )
            }
            Phase::Done => return None,
        })
    }

    /// The next request to send, or `None` once the read is over.
    pub fn next_request(&mut self) -> Option<Request> {
        let (method, params, max_bytes) = self.request_for()?;
        let id = match self.pending {
            Some(id) => id,
            None => {
                let id = self.next_id;
                self.next_id += 1;
                self.pending = Some(id);
                id
            }
        };
        Some(Request::bounded(
            id,
            envelope(id, method, params),
            max_bytes,
        ))
    }

    /// Judges the response to the pending request. A body for any other id is refused and changes
    /// nothing.
    pub fn accept_response(&mut self, id: u64, body: &str) -> Result<(), Error> {
        if self.pending != Some(id) {
            return Err(Error::rpc("response does not answer this request"));
        }
        self.pending = None;
        let max = match self.phase {
            Phase::Events { .. } => MAX_EVENT_PAGE_BYTES,
            _ => crate::rpc::MAX_RESPONSE_BYTES,
        };
        let answer = judge::answer_within(body, id, max);
        self.phase = match self.advance(answer) {
            Ok(phase) => phase,
            Err(Stop::Repin) => match self.attempt() {
                Some(attempt) if attempt + 1 < PINNED_READ_ATTEMPTS => {
                    self.linked = vec![None; self.guids.len()];
                    Phase::Block {
                        attempt: attempt + 1,
                    }
                }
                _ => Phase::Done,
            },
            Err(Stop::Fail) => Phase::Done,
        };
        Ok(())
    }

    /// The host could not complete the pending request: the read ends with nothing found.
    pub fn transport_failed(&mut self, id: u64) {
        if self.pending == Some(id) {
            self.pending = None;
            self.phase = Phase::Done;
        }
    }

    fn attempt(&self) -> Option<u32> {
        match &self.phase {
            Phase::ClassHash { pin } | Phase::Bisect { pin, .. } | Phase::Events { pin, .. } => {
                Some(pin.attempt)
            }
            _ => None,
        }
    }

    fn advance(&mut self, answer: Option<Answer>) -> Result<Phase, Stop> {
        let pinned = self.attempt().is_some();
        let result = match answer {
            Some(Answer::Result(result)) => result,
            Some(Answer::Error {
                code: Some(BLOCK_NOT_FOUND),
                ..
            }) if pinned => return Err(Stop::Repin),
            Some(Answer::Error {
                code: Some(CONTRACT_NOT_FOUND),
                ..
            }) => {
                // Below the deployment block: the bisection's lower half is empty.
                if let Phase::Bisect {
                    pin,
                    low,
                    high,
                    steps,
                } = self.phase.clone()
                {
                    return self.bisect(pin, low + (high - low) / 2 + 1, high, steps);
                }
                return Err(Stop::Fail);
            }
            _ => return Err(Stop::Fail),
        };
        match self.phase.clone() {
            Phase::ChainId => match judge::chain(Some(Answer::Result(result)), self.network) {
                ChainAnswer::Match => Ok(Phase::Block { attempt: 0 }),
                _ => Err(Stop::Fail),
            },
            Phase::Block { attempt } => {
                let hash = result
                    .get("block_hash")
                    .and_then(Value::as_str)
                    .and_then(lenient_hex_felt)
                    .ok_or(Stop::Fail)?;
                let number = result
                    .get("block_number")
                    .and_then(safe_non_negative_integer)
                    .ok_or(Stop::Fail)?;
                Ok(Phase::ClassHash {
                    pin: Pin {
                        attempt,
                        hash: felt::canonical(&hash),
                        number,
                    },
                })
            }
            Phase::ClassHash { pin } => {
                if result.as_str().and_then(felt::parse) != Some(self.class) {
                    return Err(Stop::Fail);
                }
                let high = pin.number;
                self.bisect(pin, 0, high, 0)
            }
            Phase::Bisect {
                pin,
                low,
                high,
                steps,
            } => {
                // `getClassHashAt` answered: deployed by then, whatever the class.
                result.as_str().and_then(felt::parse).ok_or(Stop::Fail)?;
                self.bisect(pin, low, low + (high - low) / 2, steps)
            }
            Phase::Events {
                pin, from, pages, ..
            } => self.page(&result, pin, from, pages + 1),
            Phase::Done => Ok(Phase::Done),
        }
    }

    /// One bisection step taken: the next probe, or the events from the deployment block.
    fn bisect(&self, pin: Pin, low: u64, high: u64, steps: u32) -> Result<Phase, Stop> {
        if low >= high {
            return Ok(Phase::Events {
                pin,
                from: low,
                token: None,
                pages: 0,
            });
        }
        if steps >= MAX_BISECTION_STEPS {
            return Err(Stop::Fail);
        }
        Ok(Phase::Bisect {
            pin,
            low,
            high,
            steps: steps + 1,
        })
    }

    /// One page of `SignerLinked` events judged (`signerKeysFromEvents`).
    fn page(&mut self, result: &Value, pin: Pin, from: u64, pages: u32) -> Result<Phase, Stop> {
        if pages > MAX_EVENT_PAGES {
            return Err(Stop::Fail);
        }
        let events = result
            .get("events")
            .and_then(Value::as_array)
            .ok_or(Stop::Fail)?;
        for event in events {
            let strings = |key: &str| -> Option<Vec<&str>> {
                event
                    .get(key)?
                    .as_array()?
                    .iter()
                    .map(Value::as_str)
                    .collect()
            };
            let (keys, data) = (
                strings("keys").ok_or(Stop::Fail)?,
                strings("data").ok_or(Stop::Fail)?,
            );
            self.remember(&keys, &data)?;
        }
        match result.get("continuation_token") {
            None | Some(Value::Null) => {
                self.discovery = Some(self.found());
                Ok(Phase::Done)
            }
            Some(Value::String(token)) => Ok(Phase::Events {
                pin,
                from,
                token: Some(token.clone()),
                pages,
            }),
            Some(_) => Err(Stop::Fail),
        }
    }

    /// `linkedSigner` then `rememberLinkedSigner`.
    fn remember(&mut self, keys: &[&str], data: &[&str]) -> Result<(), Stop> {
        let at = |values: &[&str], index: usize| {
            values
                .get(index)
                .and_then(|value| felt::parse(value))
                .ok_or(Stop::Fail)
        };
        let guid = felt::canonical(&at(keys, 1)?);
        let Some(slot) = self.guids.iter().position(|known| *known == guid) else {
            return Ok(());
        };
        let discriminator = at(data, 0)?;
        let signer = if discriminator == Felt::ZERO {
            let key = at(data, 1)?;
            if key == Felt::ZERO
                || signer_guid(&key).ok().map(|g| felt::canonical(&g)) != Some(guid)
            {
                return Err(Stop::Fail);
            }
            Linked::Stark(felt::canonical(&key))
        } else {
            Linked::Other(
                UnsupportedSignerKind::from_discriminator(&discriminator).ok_or(Stop::Fail)?,
            )
        };
        match &self.linked[slot] {
            Some(existing) if *existing != signer => Err(Stop::Fail),
            _ => {
                self.linked[slot] = Some(signer);
                Ok(())
            }
        }
    }

    fn found(&self) -> SignerDiscovery {
        let mut discovery = SignerDiscovery::default();
        for (guid, linked) in self.guids.iter().zip(&self.linked) {
            match linked {
                Some(Linked::Stark(key)) => discovery.signer_public_keys.push(key.clone()),
                Some(Linked::Other(kind)) => {
                    discovery.unsupported_signers.push(UnsupportedSigner {
                        guid: guid.clone(),
                        kind: *kind,
                    })
                }
                None => {}
            }
        }
        discovery
    }
}

#[cfg(test)]
#[path = "multisig_signers_tests.rs"]
mod tests;
