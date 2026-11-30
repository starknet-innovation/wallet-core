//! What a proof job (or a preparation around one) asks of its host: `ProofStep`, and what each
//! step is for.

use std::fmt;

use zeroize::Zeroizing;

use super::held::HeldProof;
use super::proof::{CallAndProof, ProofRefusal};

/// What a step is for; progress copy only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofPurpose {
    OutgoingState,
    IncomingState,
    PoolNonce,
    /// A resumed proof's window: the chain's block number.
    BlockNumber,
    /// A resumed proof's window: the pool's `get_proof_validity_blocks`.
    ProofValidity,
    Prove,
    /// A preparation's maturity wait: a prior write's status or receipt, or the chain's tip
    /// (`prepare`).
    Maturity,
    /// A preparation's historical-state read at the candidate block (`readiness`).
    Readiness,
}

/// The next thing the host must do for a proof job.
#[derive(Clone, PartialEq, Eq)]
pub enum ProofStep {
    /// POST `body` to `url` with `Content-Type: application/json`; no redirects, no cache, read at
    /// most `MAX_RESPONSE_BYTES` (`prover::MAX_PROVE_RESPONSE_BYTES` for `Prove`); reply `Http`
    /// (same id) or `TransportFailure`. A `Prove` attempt times out after
    /// `ProverRetry::request_timeout_ms`, reported as `TransportFailure`.
    /// `body` CONTAINS THE VIEWING KEY: never log, persist, display or inspect it. It is wiped
    /// when the step is dropped; a wallet that must copy it out (across FFI) makes that one copy.
    Post {
        id: u64,
        url: String,
        body: Zeroizing<Vec<u8>>,
        purpose: ProofPurpose,
    },
    /// JSON-RPC to the network's chain-proven endpoint (public data only); reply `Rpc` or
    /// `TransportFailure`.
    Rpc {
        id: u64,
        body: String,
        purpose: ProofPurpose,
    },
    /// Sleep, then reply `WaitElapsed`.
    Wait { delay_ms: u64 },
    /// Terminal. The job is closed.
    Finished { proof: CallAndProof },
    /// Terminal, not a failure: a multisig's co-owners have not all signed. The wallet keeps
    /// `held.redact(marker)` and resumes it with a new job once they have. Holds the viewing key.
    Held { held: HeldProof },
    /// Terminal, not a failure: the held proof's block is past the pool's proof window. The
    /// wallet drops the held record; the action is compiled and signed again in a new job.
    Expired,
    /// Terminal. The job is closed.
    Failed { refusal: ProofRefusal },
}

impl fmt::Debug for ProofStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Post {
                id,
                url,
                body,
                purpose,
            } => f
                .debug_struct("Post")
                .field("id", id)
                .field("url", url)
                .field("body", &format_args!("[redacted {} bytes]", body.len()))
                .field("purpose", purpose)
                .finish(),
            Self::Rpc { id, body, purpose } => f
                .debug_struct("Rpc")
                .field("id", id)
                .field("body", body)
                .field("purpose", purpose)
                .finish(),
            Self::Wait { delay_ms } => f.debug_struct("Wait").field("delay_ms", delay_ms).finish(),
            Self::Finished { proof } => f.debug_struct("Finished").field("proof", proof).finish(),
            Self::Held { held } => f.debug_struct("Held").field("held", held).finish(),
            Self::Expired => f.write_str("Expired"),
            Self::Failed { refusal } => f.debug_struct("Failed").field("refusal", refusal).finish(),
        }
    }
}
