//! Whether a multisig class is declared on a network, as a sans-IO read (the extension's
//! `isArgentMultisigClassDeclared` in `packages/features/multisig/src/deploy.ts`): the Sierra
//! class, then its CASM, whose compiled class hash must be the pinned one.

use serde_json::{json, Map, Value};
use starknet_rust_core::types::contract::{CompiledClass, IntOrList};
use starknet_types_core::felt::Felt;

use super::multisig::ArgentMultisigClass;
use crate::kms::NetworkId;
use crate::rpc::{envelope, Request};
use crate::send::judge::{self, Answer, ChainAnswer};
use crate::Error;

/// A class definition is large; this bound applies to the class-declared read only (the pinned
/// Argent Multisig 0.2 CASM is 2.4 MB as Argent publishes it, pretty-printed).
const MAX_CLASS_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const CLASS_HASH_NOT_FOUND: i64 = 28;
/// The extension's refusal when the declared CASM cannot be hashed.
pub const CLASS_MALFORMED: &str = "Declared Argent multisig class is malformed";
/// The extension's refusal when the declared CASM hashes to another compiled class hash.
pub const CLASS_NOT_PINNED: &str = "Declared Argent multisig class does not match the stable pin";

#[derive(Debug, Clone, Copy)]
enum ClassPhase {
    ChainId,
    GetClass,
    GetCasm,
    Done(Option<bool>),
}

/// Whether a class is declared on a network. Only a class-not-found answer (JSON-RPC 28, or an
/// error whose text says "class hash not found", as the extension matches it) to either request
/// means `false`. A declared class's CASM must hash (Blake2s, as starknet.js's
/// `hash.computeCompiledClassHash` does by default) to the pinned compiled class hash; otherwise
/// the read settles unknown and `accept_response` refuses with [`CLASS_MALFORMED`] or
/// [`CLASS_NOT_PINNED`].
#[derive(Debug, Clone)]
pub struct ClassDeclaredRead {
    network: NetworkId,
    class_hash: String,
    compiled_class_hash: Felt,
    phase: ClassPhase,
    pending: Option<u64>,
    next_id: u64,
}

impl ClassDeclaredRead {
    /// Starts a read of whether `class` is declared on `network` with the CASM whose compiled
    /// class hash is `compiled_class_hash`. The requests name the class hash exactly as the class
    /// spells it.
    pub fn new(network: NetworkId, class: &ArgentMultisigClass, compiled_class_hash: Felt) -> Self {
        Self {
            network,
            class_hash: class.class_hash().to_string(),
            compiled_class_hash,
            phase: ClassPhase::ChainId,
            pending: None,
            next_id: 1,
        }
    }

    /// The next request, or `None` once decided.
    pub fn next_request(&mut self) -> Option<Request> {
        let (method, params) = match self.phase {
            ClassPhase::ChainId => ("starknet_chainId", json!([])),
            ClassPhase::GetClass => (
                "starknet_getClass",
                json!({ "block_id": "latest", "class_hash": self.class_hash }),
            ),
            ClassPhase::GetCasm => (
                "starknet_getCompiledCasm",
                json!({ "class_hash": self.class_hash }),
            ),
            ClassPhase::Done(_) => return None,
        };
        let id = self.pending.unwrap_or(self.next_id);
        if self.pending.is_none() {
            self.pending = Some(id);
            self.next_id += 1;
        }
        Some(Request::bounded(
            id,
            envelope(id, method, params),
            MAX_CLASS_RESPONSE_BYTES,
        ))
    }

    /// Judges the pending response; any other id is refused and leaves the read pending. A CASM
    /// that does not hash, or hashes to another compiled class hash, settles the read unknown and
    /// is refused with [`CLASS_MALFORMED`] or [`CLASS_NOT_PINNED`].
    pub fn accept_response(&mut self, id: u64, body: &str) -> Result<(), Error> {
        if self.pending != Some(id) {
            return Err(Error::rpc("response does not answer this request"));
        }
        self.pending = None;
        let answer = judge::answer_within(body, id, MAX_CLASS_RESPONSE_BYTES);
        let mut refusal = None;
        self.phase = match (self.phase, answer) {
            (ClassPhase::ChainId, Some(Answer::Result(chain))) => {
                match judge::chain(Some(Answer::Result(chain)), self.network) {
                    ChainAnswer::Match => ClassPhase::GetClass,
                    _ => ClassPhase::Done(None),
                }
            }
            (ClassPhase::GetClass, Some(Answer::Result(class))) if class.is_object() => {
                ClassPhase::GetCasm
            }
            (ClassPhase::GetCasm, Some(Answer::Result(casm))) => match compiled_class_hash(casm) {
                Some(hash) if hash == self.compiled_class_hash => ClassPhase::Done(Some(true)),
                Some(_) => {
                    refusal = Some(CLASS_NOT_PINNED);
                    ClassPhase::Done(None)
                }
                None => {
                    refusal = Some(CLASS_MALFORMED);
                    ClassPhase::Done(None)
                }
            },
            (
                ClassPhase::GetClass | ClassPhase::GetCasm,
                Some(Answer::Error { code, text, .. }),
            ) if code == Some(CLASS_HASH_NOT_FOUND) || text.contains("class hash not found") => {
                ClassPhase::Done(Some(false))
            }
            _ => ClassPhase::Done(None),
        };
        refusal.map_or(Ok(()), |reason| Err(Error::invalid(reason)))
    }

    /// The host could not complete the pending request.
    pub fn transport_failed(&mut self, id: u64) {
        if self.pending == Some(id) {
            self.pending = None;
            self.phase = ClassPhase::Done(None);
        }
    }

    /// Whether the read has settled (including as unavailable).
    pub fn finished(&self) -> bool {
        matches!(self.phase, ClassPhase::Done(_))
    }

    /// `Some(declared)` once known; `None` while pending, when the network was unavailable, or
    /// when the declared CASM was refused.
    pub fn declared(&self) -> Option<bool> {
        match self.phase {
            ClassPhase::Done(declared) => declared,
            _ => None,
        }
    }
}

/// The compiled class hash of a `starknet_getCompiledCasm` result, over only the fields
/// starknet.js's `computeCompiledClassHash` reads (`bytecode`, `bytecode_segment_lengths`,
/// `entry_points_by_type`); `None` when it cannot be hashed.
fn compiled_class_hash(casm: Value) -> Option<Felt> {
    let Value::Object(mut casm) = casm else {
        return None;
    };
    let mut hashed = Map::new();
    for key in [
        "bytecode",
        "bytecode_segment_lengths",
        "entry_points_by_type",
    ] {
        if let Some(value) = casm.remove(key) {
            hashed.insert(key.into(), value);
        }
    }
    // Not hashed, but required by the type.
    hashed.insert("prime".into(), json!(""));
    hashed.insert("compiler_version".into(), json!(""));
    hashed.insert("hints".into(), json!([]));
    let class: CompiledClass = serde_json::from_value(Value::Object(hashed)).ok()?;
    // starknet-rust-core slices the bytecode by these lengths unchecked: a hostile tree that does
    // not cover it exactly would panic there, so it is refused first (starknet.js throws on it).
    if let Some(lengths) = &class.bytecode_segment_lengths {
        if segments_length(lengths)? != class.bytecode.len() as u64 {
            return None;
        }
    }
    class.class_hash().ok()
}

fn segments_length(lengths: &IntOrList) -> Option<u64> {
    match lengths {
        IntOrList::Int(length) => Some(*length),
        IntOrList::List(items) => items.iter().try_fold(0u64, |total, item| {
            total.checked_add(segments_length(item)?)
        }),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;
    use crate::accounts::multisig::tests::class;

    /// Argent Multisig 0.2's CASM exactly as Argent publishes it (argent-contracts-starknet
    /// `1352198956f36fb35fa544c4e46a3507a3ec20e3`, `deployments/artifacts/multisig-0.2.0-0x07aeca…
    /// /ArgentMultisigAccount.casm`, sha256 `ca265846…26ac63`, the digest Bramble's
    /// `scripts/check-argent-contracts.ts` pins).
    const PINNED_CASM: &str = include_str!("../../tests/fixtures/argent-multisig-0.2.0.casm");
    /// Bramble's `ARGENT_MULTISIG_CONTRACT.compiledClassHash`.
    const PINNED: &str = "0x010972dc21f31635a6e90d524295e4e356a565e21dd1dbe986c476dbe9d0f8c9";
    const SEPOLIA: &str = "0x534e5f5345504f4c4941";

    fn pinned() -> Felt {
        Felt::from_hex(PINNED).unwrap()
    }

    fn answer(read: &mut ClassDeclaredRead, reply: Value) -> (String, Result<(), Error>) {
        let request = read.next_request().unwrap();
        let mut body = json!({"jsonrpc": "2.0", "id": request.id});
        body.as_object_mut()
            .unwrap()
            .extend(reply.as_object().unwrap().clone());
        let result = read.accept_response(request.id, &body.to_string());
        (request.body, result)
    }

    fn reply(read: &mut ClassDeclaredRead, reply: Value) -> String {
        let (body, result) = answer(read, reply);
        result.unwrap();
        body
    }

    fn after_chain(chain: &str, compiled: Felt) -> ClassDeclaredRead {
        let mut read = ClassDeclaredRead::new(NetworkId::Sepolia, &class(), compiled);
        reply(&mut read, json!({ "result": chain }));
        read
    }

    fn after_class(compiled: Felt) -> ClassDeclaredRead {
        let mut read = after_chain(SEPOLIA, compiled);
        reply(&mut read, json!({ "result": { "abi": "[]" } }));
        read
    }

    fn casm() -> Value {
        serde_json::from_str(PINNED_CASM).unwrap()
    }

    #[test]
    fn the_pinned_casm_hashes_to_the_pinned_compiled_class_hash() {
        assert_eq!(compiled_class_hash(casm()), Some(pinned()));
        let mut read = after_chain(SEPOLIA, pinned());
        let body = reply(&mut read, json!({ "result": { "abi": "[]" } }));
        assert!(body.contains("starknet_getClass") && body.contains(class().class_hash()));
        assert!(!read.finished(), "the CASM is read next");
        let body = reply(&mut read, json!({ "result": casm() }));
        assert!(body.contains("starknet_getCompiledCasm") && body.contains(class().class_hash()));
        assert_eq!(read.declared(), Some(true));
        assert!(read.next_request().is_none());
    }

    #[test]
    fn another_compiled_class_hash_is_refused() {
        let mut read = after_class(Felt::ONE);
        let (_, result) = answer(&mut read, json!({ "result": casm() }));
        assert!(
            matches!(result, Err(Error::InvalidInput { reason }) if reason == CLASS_NOT_PINNED)
        );
        assert!(read.finished());
        assert_eq!(read.declared(), None);
    }

    #[test]
    fn a_casm_that_does_not_hash_is_refused() {
        let mut short = casm();
        short["bytecode"].as_array_mut().unwrap().pop();
        let mut overflow = casm();
        overflow["bytecode_segment_lengths"] = json!([u64::MAX, 2]);
        let mut builtin = casm();
        builtin["entry_points_by_type"]["EXTERNAL"][0]["builtins"] = json!(["é"]);
        let mut no_entry_points = casm();
        no_entry_points
            .as_object_mut()
            .unwrap()
            .remove("entry_points_by_type");
        for malformed in [short, overflow, builtin, no_entry_points, json!("0x1")] {
            let mut read = after_class(pinned());
            let (_, result) = answer(&mut read, json!({ "result": malformed }));
            assert!(
                matches!(result, Err(Error::InvalidInput { reason }) if reason == CLASS_MALFORMED)
            );
            assert!(read.finished());
            assert_eq!(read.declared(), None);
        }
    }

    #[test]
    fn only_class_not_found_means_undeclared() {
        for not_found in [
            json!({ "error": { "code": 28, "message": "x" } }),
            json!({ "error": { "code": -32603, "message": "Class hash not found" } }),
        ] {
            let mut missing = after_chain(SEPOLIA, pinned());
            reply(&mut missing, not_found.clone());
            assert_eq!(missing.declared(), Some(false), "getClass");
            let mut missing = after_class(pinned());
            reply(&mut missing, not_found);
            assert_eq!(missing.declared(), Some(false), "getCompiledCasm");
        }

        for other in [
            json!({ "error": { "code": 24, "message": "x" } }),
            json!({ "result": "0x1" }),
        ] {
            let mut read = after_chain(SEPOLIA, pinned());
            reply(&mut read, other);
            assert!(read.finished());
            assert_eq!(read.declared(), None);
        }
        let mut read = after_class(pinned());
        reply(
            &mut read,
            json!({ "error": { "code": 24, "message": "x" } }),
        );
        assert!(read.finished());
        assert_eq!(read.declared(), None);

        let wrong_chain = after_chain("0x534e5f4d41494e", pinned());
        assert!(wrong_chain.finished());
        assert_eq!(wrong_chain.declared(), None);
    }

    #[test]
    fn a_stray_reply_is_refused_and_a_transport_failure_settles_unknown() {
        let mut read = ClassDeclaredRead::new(NetworkId::Sepolia, &class(), pinned());
        let request = read.next_request().unwrap();
        assert_eq!(
            read.next_request().unwrap().id,
            request.id,
            "same pending id"
        );
        assert!(read.accept_response(request.id + 1, "{}").is_err());
        assert!(!read.finished());
        read.transport_failed(request.id);
        assert!(read.finished());
        assert_eq!(read.declared(), None);
    }
}
