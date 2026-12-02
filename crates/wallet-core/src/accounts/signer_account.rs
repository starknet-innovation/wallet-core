//! A participant's signer key from their account address, as a sans-IO read (the extension's
//! `getMultisigSignerAccount` in `packages/features/multisig/src/signer-account.ts`): the class
//! at one pinned accepted block (`withPinnedBlock`, re-pinned at most three times when the node
//! does not know the pin), then the OpenZeppelin `get_public_key` or the Argent owner
//! (`argentOwnerAt`: `get_owner`, and `get_owner_type` must be a Stark key) at that block. Any
//! other class, an undeployed contract and a malformed answer are refused with the extension's
//! sentences; an account address is never signing authority by itself.
//!
//! Which classes count as OpenZeppelin and Argent is the wallet's (`SignerClasses`). As every
//! read here, the endpoint's chain id is proved first.

use serde_json::{json, Value};
use starknet_types_core::felt::Felt;

use super::AccountFamily;
use crate::js::felt::{canonical_felt, same_felt};
use crate::kms::{selector, NetworkId};
use crate::nostr::safe_non_negative_integer;
use crate::rpc::{envelope, Request};
use crate::send::judge::{self, Answer, ChainAnswer};
use crate::{felt, Error};

const PINNED_READ_ATTEMPTS: u32 = 3;
const CONTRACT_NOT_FOUND: i64 = 20;
const BLOCK_NOT_FOUND: i64 = 24;

/// `requireFelt`'s refusal for the address.
pub const INVALID_ADDRESS: &str = "Invalid signer account address";
const INVALID_BLOCK: &str = "Invalid accepted block response";
const INVALID_CLASS: &str = "Invalid signer account class response";
const NOT_DEPLOYED: &str =
    "This account is not deployed yet. Ask the participant to copy their public key from Receive.";
const UNSUPPORTED_CLASS: &str = "This account type cannot provide a signer key automatically. \
                                 Ask the participant to copy their public key from Receive.";
const NOT_STARK_OWNER: &str = "This Argent account does not use a Stark public-key owner. Ask \
                               the participant to share a supported public key.";

/// The classes whose signer key the read knows how to ask for: Bramble's are the extension's
/// `OPENZEPPELIN_ACCOUNT_CLASS_HASH` and `ARGENT_ACCOUNT_CONTRACT.classHash`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerClasses {
    pub open_zeppelin: Felt,
    pub argent: Felt,
}

/// `MultisigSignerAccount`: the account's family, canonical address and Stark signer key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerAccount {
    pub family: AccountFamily,
    pub address: String,
    pub public_key: String,
}

#[derive(Debug, Clone)]
enum Phase {
    ChainId,
    Block {
        attempt: u32,
    },
    Class {
        attempt: u32,
        block: String,
    },
    PublicKey {
        attempt: u32,
        block: String,
    },
    Owner {
        attempt: u32,
        block: String,
    },
    OwnerType {
        attempt: u32,
        block: String,
        owner: Value,
    },
    Done,
}

/// The read; `signer()` once it found one, `accept_response`'s error for a refusal.
#[derive(Debug, Clone)]
pub struct SignerAccountRead {
    network: NetworkId,
    address: Felt,
    classes: SignerClasses,
    phase: Phase,
    pending: Option<u64>,
    next_id: u64,
    signer: Option<SignerAccount>,
}

/// `requireFelt`: `canonicalFelt` (`BigInt` of the text), then a non-zero field element.
fn require_felt(value: Option<&Value>) -> Option<Felt> {
    felt::parse_non_zero(&canonical_felt(value?.as_str()?)?)
}

/// `oneFelt`: exactly one element, a non-zero felt; the two refusals name `label`.
fn one_felt(result: &Value, label: &str) -> Result<Felt, String> {
    match result.as_array() {
        Some(values) if values.len() == 1 => {
            require_felt(values.first()).ok_or_else(|| format!("Invalid {label}"))
        }
        _ => Err(format!("Invalid {label} response")),
    }
}

impl SignerAccountRead {
    /// Starts a read of `address` on `network`; an address that is not a non-zero felt is
    /// refused with [`INVALID_ADDRESS`].
    pub fn new(network: NetworkId, address: &str, classes: SignerClasses) -> Result<Self, Error> {
        let address = require_felt(Some(&Value::from(address)))
            .ok_or_else(|| Error::invalid(INVALID_ADDRESS))?;
        Ok(Self {
            network,
            address,
            classes,
            phase: Phase::ChainId,
            pending: None,
            next_id: 1,
            signer: None,
        })
    }

    fn call(&self, block: &str, entrypoint: &str) -> (&'static str, Value) {
        (
            "starknet_call",
            json!({
                "block_id": { "block_hash": block },
                "request": {
                    "calldata": [],
                    "contract_address": felt::canonical(&self.address),
                    "entry_point_selector": felt::canonical(&selector(entrypoint)),
                },
            }),
        )
    }

    /// The next request, or `None` once decided.
    pub fn next_request(&mut self) -> Option<Request> {
        let (method, params) = match &self.phase {
            Phase::ChainId => ("starknet_chainId", json!([])),
            Phase::Block { .. } => ("starknet_blockHashAndNumber", json!([])),
            Phase::Class { block, .. } => (
                "starknet_getClassHashAt",
                json!({
                    "block_id": { "block_hash": block },
                    "contract_address": felt::canonical(&self.address),
                }),
            ),
            Phase::PublicKey { block, .. } => self.call(block, "get_public_key"),
            Phase::Owner { block, .. } => self.call(block, "get_owner"),
            Phase::OwnerType { block, .. } => self.call(block, "get_owner_type"),
            Phase::Done => return None,
        };
        let id = self.pending.unwrap_or(self.next_id);
        if self.pending.is_none() {
            self.pending = Some(id);
            self.next_id += 1;
        }
        Some(Request::new(id, envelope(id, method, params)))
    }

    /// Judges the pending response; any other id is refused and leaves the read pending. A
    /// refusal (the extension's sentence) settles the read with no signer; so does an answer the
    /// extension would only rethrow (a failed or unreadable reply, a pin no node knew three
    /// times), which returns `Ok`.
    pub fn accept_response(&mut self, id: u64, body: &str) -> Result<(), Error> {
        if self.pending != Some(id) {
            return Err(Error::rpc("response does not answer this request"));
        }
        self.pending = None;
        let phase = std::mem::replace(&mut self.phase, Phase::Done);
        match self.advance(phase, judge::answer(body, id)) {
            Ok(next) => {
                self.phase = next;
                Ok(())
            }
            Err(reason) => Err(Error::InvalidInput { reason }),
        }
    }

    fn advance(&mut self, phase: Phase, answer: Option<Answer>) -> Result<Phase, String> {
        let result = match answer {
            Some(Answer::Result(result)) => result,
            Some(Answer::Error { code, text }) if !matches!(phase, Phase::ChainId) => {
                // `isContractNotFoundError` over the whole read, then `withPinnedBlock`'s re-pin
                // for a pinned read (`isBlockNotFoundError`); anything else is rethrown.
                if code == Some(CONTRACT_NOT_FOUND) || text.contains("contract not found") {
                    return Err(NOT_DEPLOYED.into());
                }
                let attempt = match &phase {
                    Phase::Class { attempt, .. }
                    | Phase::PublicKey { attempt, .. }
                    | Phase::Owner { attempt, .. }
                    | Phase::OwnerType { attempt, .. } => Some(*attempt),
                    _ => None,
                };
                let missing_block =
                    code == Some(BLOCK_NOT_FOUND) || text.contains("block not found");
                return Ok(match attempt {
                    Some(attempt) if missing_block && attempt + 1 < PINNED_READ_ATTEMPTS => {
                        Phase::Block {
                            attempt: attempt + 1,
                        }
                    }
                    _ => Phase::Done,
                });
            }
            _ => return Ok(Phase::Done),
        };
        Ok(match phase {
            Phase::ChainId => match judge::chain(Some(Answer::Result(result)), self.network) {
                ChainAnswer::Match => Phase::Block { attempt: 0 },
                _ => Phase::Done,
            },
            Phase::Block { attempt } => {
                let hash = require_felt(result.get("block_hash"));
                let number = result
                    .get("block_number")
                    .and_then(safe_non_negative_integer);
                match (hash, number) {
                    (Some(hash), Some(_)) => Phase::Class {
                        attempt,
                        block: felt::canonical(&hash),
                    },
                    _ => return Err(INVALID_BLOCK.into()),
                }
            }
            Phase::Class { attempt, block } => {
                let class = result.as_str().filter(|class| felt::parse(class).is_some());
                let class = class.ok_or_else(|| INVALID_CLASS.to_string())?;
                if same_felt(class, &felt::canonical(&self.classes.open_zeppelin)) {
                    Phase::PublicKey { attempt, block }
                } else if same_felt(class, &felt::canonical(&self.classes.argent)) {
                    Phase::Owner { attempt, block }
                } else {
                    return Err(UNSUPPORTED_CLASS.into());
                }
            }
            Phase::PublicKey { .. } => {
                let key = one_felt(&result, "OpenZeppelin signer public key")?;
                self.found(AccountFamily::OpenZeppelin, key)
            }
            Phase::Owner { attempt, block } => Phase::OwnerType {
                attempt,
                block,
                owner: result,
            },
            Phase::OwnerType { owner, .. } => {
                let stark = result.as_array().is_some_and(|values| {
                    values.len() == 1 && values[0].as_str().is_some_and(|t| same_felt(t, "0x0"))
                });
                if !stark {
                    return Err(NOT_STARK_OWNER.into());
                }
                let key = one_felt(&owner, "Argent signer public key")?;
                self.found(AccountFamily::Argent, key)
            }
            Phase::Done => Phase::Done,
        })
    }

    fn found(&mut self, family: AccountFamily, key: Felt) -> Phase {
        self.signer = Some(SignerAccount {
            family,
            address: felt::canonical(&self.address),
            public_key: felt::canonical(&key),
        });
        Phase::Done
    }

    /// The host could not complete the pending request.
    pub fn transport_failed(&mut self, id: u64) {
        if self.pending == Some(id) {
            self.pending = None;
            self.phase = Phase::Done;
        }
    }

    /// Whether the read has settled.
    pub fn finished(&self) -> bool {
        matches!(self.phase, Phase::Done)
    }

    /// The signer, once found; `None` while pending, refused or unavailable.
    pub fn signer(&self) -> Option<SignerAccount> {
        self.signer.clone()
    }
}

#[cfg(test)]
#[path = "signer_account_tests.rs"]
mod tests;
