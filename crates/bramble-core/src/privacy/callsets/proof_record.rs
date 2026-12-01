//! Device-local proof and durable handoff to the account transaction approval.

use std::io::{ErrorKind, Read};
use std::path::Path;

use serde::{Deserialize, Serialize};
use wallet_core::privacy::proof::{CallAndProof, Proof, ProofLimits};
use wallet_core::send::calls::Call;
use wallet_core::send::proof_invoke::APPLY_ACTIONS;
use wallet_core::Felt;

use super::{Authorization, CoreError, Route};
use crate::{felt, files, public_store};

const MAX_BYTES: u64 = 2 * 1024 * 1024;
const PREFIX: &str = "strk20-callset-proof-";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProofRecord {
    id: String,
    proving_block: u64,
    calldata: Vec<Felt>,
    data: String,
    output: Vec<Felt>,
    facts: Vec<Felt>,
    next: Next,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
enum Next {
    AccountApproval,
}

pub(super) fn proof_file(auth: &Authorization) -> Result<String, CoreError> {
    felt::parse_canonical_non_zero(&auth.hash)
        .ok_or_else(|| super::refused("invalid STRK20 CallSet digest"))?;
    Ok(format!("{PREFIX}{}.json", auth.hash))
}

pub(super) fn load(
    dir: &Path,
    auth: &Authorization,
    route: &Route,
    block: u64,
) -> Result<Option<CallAndProof>, CoreError> {
    let unreadable = || files::storage("STRK20 CallSet proof record unreadable");
    let file = match std::fs::File::open(dir.join(proof_file(auth)?)) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(unreadable()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unreadable())?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(unreadable());
    }
    let record: ProofRecord = serde_json::from_slice(&bytes).map_err(|_| unreadable())?;
    if record.id != auth.id
        || record.proving_block != block
        || !wallet_core::privacy::prover::valid_stored_proof(
            route.pool,
            block,
            &record.calldata,
            &record.data,
            &record.output,
            &record.facts,
        )
    {
        return Err(unreadable());
    }
    Ok(Some(CallAndProof {
        call: Call {
            contract_address: route.pool,
            entrypoint: APPLY_ACTIONS.into(),
            calldata: record.calldata,
        },
        proof: Proof {
            data: record.data,
            output: record.output,
            proof_facts: record.facts,
        },
    }))
}

pub(super) fn save(
    dir: &Path,
    auth: &Authorization,
    route: &Route,
    block: u64,
    result: CallAndProof,
) -> Result<(), CoreError> {
    if result.call.entrypoint != APPLY_ACTIONS
        || result.call.contract_address != route.pool
        || !wallet_core::privacy::prover::valid_stored_proof(
            route.pool,
            block,
            &result.call.calldata,
            &result.proof.data,
            &result.proof.output,
            &result.proof.proof_facts,
        )
    {
        return Err(super::refused("invalid STRK20 proof"));
    }
    let record = ProofRecord {
        id: auth.id.clone(),
        proving_block: block,
        calldata: result.call.calldata,
        data: result.proof.data,
        output: result.proof.output,
        facts: result.proof.proof_facts,
        next: Next::AccountApproval,
    };
    if record.data.len() > ProofLimits::CEILING.proof_data_characters * 4 {
        return Err(super::refused("STRK20 proof exceeds storage limit"));
    }
    let bytes =
        serde_json::to_vec(&record).map_err(|_| files::storage("encode STRK20 CallSet proof"))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(files::storage("STRK20 CallSet proof exceeds storage limit"));
    }
    files::write_atomic(dir, &proof_file(auth)?, &bytes)
}

/// Wallet deletion removes the proof records even when the CallSet index is unreadable.
pub(crate) fn remove_all(dir: &Path) -> Result<(), CoreError> {
    for entry in std::fs::read_dir(dir).map_err(|_| files::storage("read wallet files"))? {
        let name = entry
            .map_err(|_| files::storage("read wallet file"))?
            .file_name();
        let Some(name) = name.to_str() else { continue };
        let base = name.strip_suffix(".tmp").unwrap_or(name);
        if base
            .strip_prefix(PREFIX)
            .and_then(|hash| hash.strip_suffix(".json"))
            .and_then(felt::parse_canonical_non_zero)
            .is_some()
        {
            public_store::remove(dir, base)?;
        }
    }
    Ok(())
}
