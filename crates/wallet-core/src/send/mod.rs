//! Sending, sans-IO: the mechanism under an ERC-20 transfer, a single-signer call batch
//! (`invoke`, proof-bearing through `proof_invoke`) and an account's own deployment (an Argent multisig's included, `multisig_deploy`).
//! The core builds every JSON-RPC body (`rpc_bodies`) and judges every reply (`judge`); the host
//! moves bytes. Hashing goes through Krusty (`sign`); signing itself is `kms::sign_stark_hash`.
//!
//! Product policy is an argument: the fee margin starknet.js adds to an estimate and the
//! headroom a submit-time fee may take over the reviewed one are the wallet's numbers (Bramble's
//! live in `bramble-core`). `plan::Plan` sequences the steps; the wallet lends it a
//! `plan::PlanHost` for its session, keys and activity log.
//!
//! Parity with the extension is pinned by `extension-transactions-*.json`, in `bramble-core`'s
//! `tests/transactions_{rules,wire,plan}_parity.rs`.

pub mod avnu_route;
pub mod call_decode;
pub mod calls;
pub mod escape;
pub mod fees;
pub mod invoke;
pub mod judge;
pub mod maturity;
pub mod maturity_resolve;
pub mod maturity_store;
pub mod maturity_wait;
pub mod multisig_consumed;
pub mod multisig_deploy;
pub mod multisig_import;
pub mod multisig_intent;
pub mod multisig_intent_sign;
pub mod multisig_invoke;
pub mod multisig_invoke_plan;
pub mod multisig_reconcile;
pub mod multisig_review;
pub mod multisig_stale;
mod multisig_submit_plan;
pub mod node_rejection;
pub mod plan;
mod plan_ahead;
pub mod plan_authorize;
mod plan_confirm;
mod plan_deploy;
pub mod plan_device;
pub mod plan_gasless;
mod plan_host;
pub mod plan_probe;
mod plan_probe_multisig;
mod plan_probe_recovery;
pub(crate) mod plan_proof;
mod plan_review;
mod plan_submit;
mod plan_work;
pub mod proof_invoke;
pub mod proof_relay;
pub(crate) mod proof_relay_slots;
pub mod receipt_events;
pub mod recovery;
pub use proof_relay_slots::{account_proof_effects, AccountProofEffects};
pub mod review_flags;
pub mod rpc_bodies;
pub mod sign;
pub mod types;
pub mod u256;
