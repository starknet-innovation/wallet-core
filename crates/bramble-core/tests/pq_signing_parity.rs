//! P18 post-quantum signing against what the extension's own code produced
//! (`fixtures/extension-pq-signing.jsonl`, Bramble `scripts/mobile-parity-pq-signing.ts`,
//! `bun run mobile:parity`). Each `send` line is a transfer of 1.5 STRK to `0x123` from the
//! published phrase's account 0 through the extension's send path against the same canned node as
//! `plan_support::node::Node`, signed by the vault's `signAccountHash` (`[1, scheme, (r, s)?, ...pq]`)
//! with `withPqValidationGas` on the bounds; `refusal` lines are the vault's own checks.
//!
//! Sepolia sends the core can sign (Stark-only, SLH-DSA hybrid and post-quantum-only) are replayed through the plan and must
//! put the extension's exact hash, bounds and signature on the wire. The rest are checked at the
//! fee and signature level (`fees::quote_raised`, `pq::account_signature`, Krusty's verifier).

use crate::plan_support;

use plan_support::node::*;
use plan_support::*;
use serde_json::Value;
use starknet_wallet_core::accounts::pq::{self, PqMode, PqScheme, PqSigner};
use starknet_wallet_core::send::fees::{self, Bounds};
use starknet_wallet_core::send::plan::{Account, Authorization, Kind, Plan};
use starknet_wallet_core::send::types::{SendFailureCode as Code, SendStep, StepReply};
use starknet_wallet_core::{felt, Felt};

/// Where the extension and #381 knowingly differ; each is asserted as it stands.
///
/// - "sign": the extension's `signAccountHash` never compares the recorded key with the one the
///   phrase derives (it relies on `recordPqSigner` refusing a mismatched key), so a record that
///   names another key still gets a signature, which the contract would refuse. #381's plan
///   verifies the post-quantum half against the recorded key and refuses before any write.
const KNOWN_DIFFERENCES: [&str; 1] = ["sign"];

fn rows(case: &str) -> Vec<Value> {
    include_str!("fixtures/extension-pq-signing.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|row| row["case"] == case)
        .collect()
}

fn phrase() -> String {
    capture("wire")["mnemonic"].as_str().unwrap().to_string()
}

fn felts(value: &Value) -> Vec<Felt> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|felt| f(felt.as_str().unwrap()))
        .collect()
}

fn amount(value: &Value) -> u128 {
    u128::from_str_radix(value.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// The fixture's (or the wire's) `resource_bounds`, read as `fees::Bounds`.
fn bounds(value: &Value) -> Bounds {
    let lane = |name: &str| fees::Bound {
        max_amount: amount(&value[name]["max_amount"]),
        max_price_per_unit: amount(&value[name]["max_price_per_unit"]),
    };
    Bounds {
        l1_gas: lane("l1_gas"),
        l2_gas: lane("l2_gas"),
        l1_data_gas: lane("l1_data_gas"),
    }
}

fn scheme(row: &Value) -> PqScheme {
    PqScheme::from_id(row["scheme"].as_u64().unwrap()).unwrap()
}

fn mode(row: &Value) -> PqMode {
    PqMode::from_id(row["mode"].as_u64().unwrap()).unwrap()
}

/// The signer #381 builds from a record (`vault_pq`: the legacy floor wherever the network is
/// Sepolia, as `estimateExactInvokeFee` decides it).
fn signer(row: &Value) -> PqSigner {
    PqSigner {
        scheme: scheme(row),
        mode: mode(row),
        public_key: felts(&row["publicKey"]),
        legacy_class: row["networkId"] == "SN_SEPOLIA",
    }
}

fn stark_pair(hash: &Felt) -> (Felt, Felt) {
    let key = starknet_wallet_core::derive_starknet_keypair(&phrase(), 0, 0, None)
        .unwrap()
        .private_key;
    let signed = starknet_wallet_core::sign_stark_hash(&key, &felt::canonical(hash)).unwrap();
    (f(&signed.r), f(&signed.s))
}

#[test]
fn the_bounds_add_the_validation_floor_after_the_margin() {
    let margin = bramble_core::SEND_POLICY.fee_margin_percent;
    for row in rows("send") {
        let name = row["name"].as_str().unwrap();
        let floor = if row["scheme"].is_null() {
            0
        } else {
            signer(&row).validation_l2_gas()
        };
        let (signed, quote) = fees::quote_raised(&row["estimate"], margin, floor).unwrap();
        assert_eq!(signed, bounds(&row["resourceBounds"]), "{name}: bounds");
        assert_eq!(
            quote.spend.to_decimal(),
            row["reviewedFee"]["overallFee"].as_str().unwrap(),
            "{name}: reviewed fee"
        );
    }
}

#[test]
fn the_composite_signature_is_the_extensions() {
    for row in rows("send")
        .into_iter()
        .filter(|row| !row["scheme"].is_null())
    {
        let name = row["name"].as_str().unwrap();
        let (scheme, mode) = (scheme(&row), mode(&row));
        let hash = f(row["transactionHash"].as_str().unwrap());
        let signature = felts(&row["signature"]);
        let hybrid = mode == PqMode::Hybrid;
        let expected_length = 2 + if hybrid { 2 } else { 0 } + scheme.signature_felts();
        assert_eq!(signature.len(), expected_length, "{name}: length");
        assert_eq!(
            row["signatureLength"].as_u64(),
            Some(expected_length as u64)
        );
        let pq_part = &signature[if hybrid { 4 } else { 2 }..];
        let pair = hybrid.then(|| stark_pair(&hash));
        assert_eq!(
            pq::account_signature(scheme, mode, pair, pq_part).unwrap(),
            signature,
            "{name}: composition"
        );
        let key = felts(&row["publicKey"]);
        assert!(
            pq::signature_is_valid(scheme, &key, &hash, pq_part),
            "{name}: verifies"
        );
        match scheme {
            PqScheme::SlhDsa => {
                assert_eq!(pq::pq_public_key(&phrase(), None, scheme, 0).unwrap(), key);
                let core = pq::sign_pq_hash(&phrase(), scheme, 0, &hash).unwrap();
                assert_eq!(core, pq_part, "{name}: SLH-DSA half");
            }
            // Krusty 4.2.0 from crates.io neither derives nor signs Falcon-512 (#381 holds such
            // accounts); only the verifier and the composition are checked.
            PqScheme::Falcon => assert!(pq::pq_public_key(&phrase(), None, scheme, 0).is_err()),
        }
    }
}

fn plan_for(host: &Host, row: &Value) -> Plan {
    let base = oz_account(host);
    let account = if row["scheme"].is_null() {
        base
    } else {
        Account {
            authorization: Authorization::PostQuantum(signer(row)),
            deployment: None,
            ..base
        }
    };
    let transfer = transfer(&account, "0x123", &[]).unwrap();
    Plan::new(
        account,
        Kind::Transfer(Box::new(transfer)),
        bramble_core::SEND_POLICY,
    )
}

/// Reviews and confirms `row`'s send, and returns the plan's first write unanswered.
fn first_write(host: &Host, row: &Value) -> Result<Value, Code> {
    let mut node = Node::sepolia(true);
    let mut plan = plan_for(host, row);
    let first = plan.advance(host, StepReply::Start).unwrap();
    assert_eq!(
        run_until(&mut plan, host, &mut node, first, never),
        SendStep::Review
    );
    let step = plan.advance(host, StepReply::Confirm).unwrap();
    match run_until(&mut plan, host, &mut node, step, |_, is_write| is_write) {
        write @ SendStep::Rpc { .. } => Ok(parts(&write).2["invoke_transaction"].clone()),
        end => Err(failure(end).code),
    }
}

#[test]
fn sepolia_sends_put_the_extensions_transaction_on_the_wire() {
    let replayed: Vec<Value> = rows("send")
        .into_iter()
        .filter(|row| row["networkId"] == "SN_SEPOLIA")
        .filter(|row| row["scheme"].is_null() || row["scheme"] == 1)
        .collect();
    assert_eq!(replayed.len(), 3);
    for row in replayed {
        let name = row["name"].as_str().unwrap();
        let host = Host::new();
        let invoke = first_write(&host, &row).unwrap();
        assert_eq!(
            bounds(&invoke["resource_bounds"]),
            bounds(&row["resourceBounds"]),
            "{name}"
        );
        assert_eq!(
            felts(&invoke["signature"]),
            felts(&row["signature"]),
            "{name}"
        );
        // The hash the plan signed: through `sign` for a Stark pair, `sign_pq` for the rest.
        let hash = Some(f(row["transactionHash"].as_str().unwrap()));
        if row["scheme"].is_null() {
            assert_eq!(host.signed.borrow().last().copied(), hash, "{name}: hash");
            continue;
        }
        assert_eq!(
            host.pq_signed.borrow().last().copied(),
            hash,
            "{name}: hash"
        );
        if row["mode"] == 2 {
            assert!(host.signed.borrow().is_empty(), "{name}: no Stark pair");
        } else {
            assert_eq!(
                host.signed.borrow().last().copied(),
                hash,
                "{name}: Stark hash"
            );
        }
    }
}

#[test]
fn a_key_the_phrase_does_not_derive_is_refused() {
    let [record, sign] = &rows("refusal")[..] else {
        panic!("two refusal lines");
    };
    assert_eq!(record["name"], "record");
    assert!(record["refusal"].is_string());
    assert!(record["recorded"].is_null());
    let recorded = felts(&record["signer"]["publicKey"]);
    let derived = pq::pq_public_key(&phrase(), None, PqScheme::SlhDsa, 0).unwrap();
    assert_ne!(recorded, derived);

    // The extension signs regardless; the core's verifier reads its signature as the extension's
    // Krusty does.
    assert!(KNOWN_DIFFERENCES.contains(&sign["name"].as_str().unwrap()));
    let hash = f(sign["messageHash"].as_str().unwrap());
    let signature = felts(&sign["signature"]);
    let pq_part = &signature[4..];
    let verifies = |key: &[Felt]| pq::signature_is_valid(PqScheme::SlhDsa, key, &hash, pq_part);
    assert_eq!(
        Some(verifies(&recorded)),
        sign["verifiesUnderRecorded"].as_bool()
    );
    assert_eq!(
        Some(verifies(&derived)),
        sign["verifiesUnderDerived"].as_bool()
    );
    assert!(!verifies(&recorded));

    // #381 refuses that record's send before anything is written.
    let row = serde_json::json!({
        "networkId": "SN_SEPOLIA", "scheme": 1, "mode": record["signer"]["mode"],
        "publicKey": record["signer"]["publicKey"],
    });
    let host = Host::new();
    assert_eq!(first_write(&host, &row), Err(Code::SigningFailed));
    assert!(host.records.borrow().is_empty());
}
