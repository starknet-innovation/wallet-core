//! The remote prover (the SDK's `ProvingService.proveTransaction` and
//! `ProvingServiceProofProvider.prove`, then `buildExecuteResult`): the
//! `starknet_proveTransaction` body, the judge of one attempt's reply, the retry rule, and the
//! pool's `apply_actions` call with its trailing screening attestation, through
//! `proof::judge_proof`'s bounds.
//!
//! Nothing the prover says is kept: every failure is a fixed `ProofRefusal` or `Busy`.

use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

use super::invocation::ProofInvocation;
use super::json::MAX_SAFE_INTEGER;
use super::judge;
use super::proof::{judge_proof, CallAndProof, Proof, ProofLimits, ProofRefusal, APPLY_ACTIONS};
use super::proof_facts::binds_pool_message;
use crate::send::calls::Call;
use crate::{felt, Felt};

/// Longest prove reply the core parses; hosts stop reading at this many bytes. The privacy
/// service's bound, which a legitimate maximum fits with room to spare: `ProofLimits::CEILING`
/// admits 512 Ki characters of base64 proof (ASCII, so as many bytes) and 4,096 felts each of
/// output and facts (at most 69 bytes each as `"0x<64>",`), about 1.04 MiB with the envelope.
/// `rpc::MAX_RESPONSE_BYTES` (64 KiB) would refuse real proofs.
pub const MAX_PROVE_RESPONSE_BYTES: usize = super::judge::MAX_RESPONSE_BYTES;

/// The prover's "service busy" JSON-RPC code, the one error it asks to be retried.
const SERVICE_BUSY: f64 = -32005.0;
/// The one HTTP status retried on the plain-fetch transport (`TRANSIENT_HTTP_STATUS`).
const SERVICE_UNAVAILABLE: u16 = 503;

/// `starknet_proveTransaction` at `block_number` (the proving block), as `callOnce` writes it:
/// `{"jsonrpc":"2.0","id":<id>,"method":…,"params":{"block_id":{"block_number":N},
/// "transaction":<invocation>}}`. The SDK's `id` is `Date.now()`; the host passes its own. The
/// body holds the invocation, so it carries the viewing key: same handling as
/// `PrivacyStep::Post::body`.
pub fn prove_body(id: u64, block_number: u64, invocation: &ProofInvocation) -> Zeroizing<Vec<u8>> {
    let before = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"starknet_proveTransaction\",\
         \"params\":{{\"block_id\":{{\"block_number\":{block_number}}},\"transaction\":"
    );
    invocation.json_within(&before, "}}")
}

/// The wallet's retry policy for transient prove failures (the SDK's `ProvingRetryOptions`, its
/// per-attempt `requestTimeoutMs` and `MAX_PROVE_BACKOFF_MS`). Bramble's is its
/// `STRK20_PROVER_REQUEST` with the SDK's defaults for the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProverRetry {
    /// Retries after the first attempt; 0 disables them.
    pub max_retries: u32,
    /// How long the host waits for one attempt. A timeout is a transport failure, which the SDK
    /// does not retry.
    pub request_timeout_ms: u64,
    /// The wait before retry `n` (from 0) is `base_delay_ms * 2^n`, at most `max_delay_ms`.
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
}

impl ProverRetry {
    /// The most any wallet on this core may ask for, from the SDK's own constants
    /// (`proving-service.ts`). A wallet may tighten it, never widen it: every retry re-posts the
    /// invocation, viewing key included.
    ///
    /// - `max_delay_ms`: `MAX_PROVE_BACKOFF_MS` (30 s), the cap the SDK always applies.
    /// - `base_delay_ms`: the same 30 s; a larger base would only ever wait the cap.
    /// - `max_retries`: 5, the retries the SDK's default backoff (`DEFAULT_PROVE_BASE_DELAY_MS`,
    ///   1 s, doubling) takes to reach that cap (1, 2, 4, 8, 16 s; the next is capped). Beyond it
    ///   every retry is one more full-cap wait. The SDK's default (`DEFAULT_PROVE_MAX_RETRIES`,
    ///   3, Bramble's) is under it.
    /// - `request_timeout_ms` is not clamped: the host enforces it on its own transport, and the
    ///   core never reads it.
    pub const CEILING: Self = Self {
        max_retries: 5,
        request_timeout_ms: u64::MAX,
        base_delay_ms: 30_000,
        max_delay_ms: 30_000,
    };

    /// This policy within [`ProverRetry::CEILING`].
    pub fn clamped(&self) -> Self {
        let ceiling = Self::CEILING;
        Self {
            max_retries: self.max_retries.min(ceiling.max_retries),
            request_timeout_ms: self.request_timeout_ms,
            base_delay_ms: self.base_delay_ms.min(ceiling.base_delay_ms),
            max_delay_ms: self.max_delay_ms.min(ceiling.max_delay_ms),
        }
    }

    /// `callWithRetry`: after attempt `attempt` (from 0) came back [`ProveOutcome::Busy`], the
    /// wait before trying again, or `None` once the retries are spent.
    pub fn delay_ms(&self, attempt: u32) -> Option<u64> {
        (attempt < self.max_retries).then(|| {
            let factor = 1u64.checked_shl(attempt).unwrap_or(u64::MAX);
            self.base_delay_ms
                .saturating_mul(factor)
                .min(self.max_delay_ms)
        })
    }
}

/// What one prove attempt came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProveOutcome {
    /// The judged `apply_actions` call and its proof.
    Proved(CallAndProof),
    /// HTTP 503 or JSON-RPC `-32005`: try again per [`ProverRetry::delay_ms`]. `throttled` when
    /// the SDK's error for it would read as a rate limit (`judge::matches_retry`), so a prover
    /// still busy after its retries ends `Throttled`, not `ProverFailed`.
    Busy {
        throttled: bool,
    },
    Refused(ProofRefusal),
}

/// The screening attestation a prover attaches to a screened deposit
/// (`additional_data.signature`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreeningAttestation {
    /// Unix seconds.
    pub issued_at: u64,
    pub sig_r: Felt,
    pub sig_s: Felt,
}

/// `screeningCalldataSuffix`: the Serde-encoded `Option<ScreeningAttestation>` that ends
/// `apply_actions`' calldata, as `CallData.compile([CairoOption])` writes it: `[1]` for `None`,
/// `[0, issued_at, sig_r, sig_s]` for `Some`.
pub fn screening_suffix(attestation: Option<&ScreeningAttestation>) -> Vec<Felt> {
    match attestation {
        None => vec![Felt::ONE],
        Some(attestation) => vec![
            Felt::ZERO,
            Felt::from(attestation.issued_at),
            attestation.sig_r,
            attestation.sig_s,
        ],
    }
}

// The result schema (`ProveTransactionResultSchema`): zod's `.strict()` is `deny_unknown_fields`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProveResult {
    proof: String,
    proof_facts: Vec<String>,
    l2_to_l1_messages: Vec<MessageToL1>,
    additional_data: Option<AdditionalData>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageToL1 {
    from_address: String,
    to_address: String,
    payload: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdditionalData {
    signature: Option<ScreeningSignature>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScreeningSignature {
    issued_at: u64,
    sig_r: String,
    sig_s: String,
}

/// Judges one prove attempt's reply: `callOnce`'s HTTP and JSON-RPC handling, the result schema,
/// then `prove` and `buildExecuteResult` for `pool` under `limits` (clamped to
/// `ProofLimits::CEILING`).
///
/// Its own envelope reading rather than `send::judge`'s, in two places as the SDK reads it (both
/// change only whether a reply is retried or read, never what is accepted as a proof):
/// `json.error` counts only when truthy, so `"error": null` beside a result is a result; and a
/// busy error (`-32005`) is retried whatever its `id` and `jsonrpc` say, as `callOnce` checks
/// neither. Stricter than the SDK everywhere else: a result, or any other error, must answer
/// this request (`"jsonrpc":"2.0"`, this `id`).
/// This structural parser is also used for SDK parity transcripts. A live job additionally
/// checks the message commitment and the proving block before returning the result.
pub fn judge_prove_reply(
    status: u16,
    body: &[u8],
    id: u64,
    pool: &Felt,
    limits: &ProofLimits,
) -> ProveOutcome {
    judge_reply(status, body, id, pool, limits, None)
}

pub(super) fn judge_job_reply(
    status: u16,
    body: &[u8],
    id: u64,
    pool: &Felt,
    limits: &ProofLimits,
    proving_block: u64,
) -> ProveOutcome {
    judge_reply(status, body, id, pool, limits, Some(proving_block))
}

fn judge_reply(
    status: u16,
    body: &[u8],
    id: u64,
    pool: &Felt,
    limits: &ProofLimits,
    proving_block: Option<u64>,
) -> ProveOutcome {
    if !(200..300).contains(&status) {
        // `ProvingServiceHttpError`'s message, which the extension's retry rule reads.
        let text = String::from_utf8_lossy(&body[..body.len().min(MAX_PROVE_RESPONSE_BYTES)]);
        let throttled = judge::matches_retry(&format!("Proving service HTTP {status}: {text}"));
        return match (status == SERVICE_UNAVAILABLE, throttled) {
            (true, _) => ProveOutcome::Busy { throttled },
            (false, true) => ProveOutcome::Refused(ProofRefusal::Throttled),
            (false, false) => ProveOutcome::Refused(ProofRefusal::ProverFailed),
        };
    }
    let invalid = ProveOutcome::Refused(ProofRefusal::InvalidProverReply);
    if body.len() > MAX_PROVE_RESPONSE_BYTES {
        return invalid;
    }
    let Ok(Value::Object(mut reply)) = serde_json::from_slice::<Value>(body) else {
        return invalid;
    };
    let answers = reply.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
        && reply.get("id").and_then(Value::as_u64) == Some(id);
    match reply.get("error").filter(|error| is_truthy(error)) {
        // `error.code === SERVICE_BUSY_CODE`: a JavaScript number, so `-32005.0` too.
        Some(error) if error.get("code").and_then(Value::as_f64) == Some(SERVICE_BUSY) => {
            ProveOutcome::Busy {
                throttled: error_throttled(error),
            }
        }
        Some(error) if error_throttled(error) => ProveOutcome::Refused(ProofRefusal::Throttled),
        Some(_) if answers => ProveOutcome::Refused(ProofRefusal::ProverFailed),
        None if answers => match reply.remove("result") {
            Some(result) => match call_and_proof(result, pool, limits, proving_block) {
                Ok(proof) => ProveOutcome::Proved(proof),
                Err(refusal) => ProveOutcome::Refused(refusal),
            },
            None => invalid,
        },
        _ => invalid,
    }
}

/// Whether `ProvingServiceError`'s message (`message`, then `: data` when `data` is a string)
/// reads as a rate limit to the extension's retry rule.
fn error_throttled(error: &Value) -> bool {
    let message = error.get("message").and_then(Value::as_str).unwrap_or("");
    match error.get("data").and_then(Value::as_str) {
        Some(data) if !data.is_empty() => judge::matches_retry(&format!("{message}: {data}")),
        _ => judge::matches_retry(message),
    }
}

/// JavaScript truthiness of a JSON value.
fn is_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(number) => number.as_f64().is_some_and(|n| n != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// The block a supported STRK20 proof committed to.
pub fn proof_base_block(facts: &[Felt]) -> Option<u64> {
    super::proof_facts::base_block(facts)
}

/// Rechecks the block and pool message carried by a local, previously judged proof.
pub fn valid_stored_proof(
    pool: Felt,
    block: u64,
    calldata: &[Felt],
    data: &str,
    output: &[Felt],
    facts: &[Felt],
) -> bool {
    let limits = ProofLimits::CEILING;
    let Some(payload) = output.get(1..) else {
        return false;
    };
    if data.is_empty()
        || crate::js::num::utf16_len(data) > limits.proof_data_characters
        || calldata.len() > limits.invoke_calldata_felts
        || output.len() < 2
        || output.len() > limits.proof_output_felts
        || facts.len() > limits.proof_facts
        || !binds_pool_message(facts, block, pool, output)
    {
        return false;
    }
    match calldata.strip_prefix(payload) {
        Some([tag]) => *tag == Felt::ONE,
        Some([tag, issued_at, _, _]) => {
            *tag == Felt::ZERO && *issued_at <= Felt::from(MAX_SAFE_INTEGER)
        }
        _ => false,
    }
}

fn felts(values: &[String]) -> Option<Vec<Felt>> {
    values.iter().map(|value| felt::parse(value)).collect()
}

/// zod's `.optional()` admits an absent key, not `null`, which serde's `Option` would.
fn has_null(value: &Value, key: &str) -> bool {
    value.get(key).is_some_and(Value::is_null)
}

fn call_and_proof(
    result: Value,
    pool: &Felt,
    limits: &ProofLimits,
    proving_block: Option<u64>,
) -> Result<CallAndProof, ProofRefusal> {
    let invalid = ProofRefusal::InvalidProverReply;
    let signature_null = result
        .get("additional_data")
        .is_some_and(|data| has_null(data, "signature"));
    if has_null(&result, "additional_data") || signature_null {
        return Err(invalid);
    }
    let result: ProveResult = serde_json::from_value(result).map_err(|_| invalid)?;
    if result.proof.is_empty() {
        return Err(invalid);
    }
    let proof_facts = felts(&result.proof_facts).ok_or(invalid)?;
    if proving_block.is_some() && result.l2_to_l1_messages.len() != 1 {
        return Err(ProofRefusal::UnboundCallOrProof);
    }
    // Every message must be well formed; only the pool's is read. The SDK takes the first from
    // the pool (by its hex spelling) and falls back to no output; here there must be exactly one
    // (by value), and its payload must hold the class hash and a span.
    let mut from_pool = Vec::new();
    for message in &result.l2_to_l1_messages {
        let from = felt::parse(&message.from_address).ok_or(invalid)?;
        let to = felt::parse(&message.to_address).ok_or(invalid)?;
        let payload = felts(&message.payload).ok_or(invalid)?;
        if from == *pool {
            if proving_block.is_some() && to != Felt::ZERO {
                return Err(ProofRefusal::UnboundCallOrProof);
            }
            from_pool.push(payload);
        }
    }
    let output = match <[Vec<Felt>; 1]>::try_from(from_pool) {
        Ok([payload]) if payload.len() >= 2 => payload,
        _ => return Err(ProofRefusal::UnboundCallOrProof),
    };
    let attestation = match result.additional_data.and_then(|data| data.signature) {
        None => None,
        Some(signature) if signature.issued_at <= MAX_SAFE_INTEGER => Some(ScreeningAttestation {
            issued_at: signature.issued_at,
            sig_r: felt::parse(&signature.sig_r).ok_or(invalid)?,
            sig_s: felt::parse(&signature.sig_s).ok_or(invalid)?,
        }),
        Some(_) => return Err(invalid),
    };
    let mut calldata = output.get(1..).unwrap_or_default().to_vec();
    calldata.extend(screening_suffix(attestation.as_ref()));
    let call = Call {
        contract_address: *pool,
        entrypoint: APPLY_ACTIONS.into(),
        calldata,
    };
    let proof = Proof {
        data: result.proof,
        output,
        proof_facts,
    };
    let judged = judge_proof(call, proof, pool, &limits.clamped())?;
    if proving_block.is_some_and(|block| {
        !binds_pool_message(
            &judged.proof.proof_facts,
            block,
            *pool,
            &judged.proof.output,
        )
    }) {
        return Err(ProofRefusal::UnboundCallOrProof);
    }
    Ok(judged)
}

#[cfg(test)]
#[path = "prover_tests.rs"]
mod tests;
