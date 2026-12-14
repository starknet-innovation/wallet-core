//! A multisig's proof held while its co-owners sign (#182, S7; the extension's `held-proof.ts`
//! and `multisig/redaction.ts`). The SDK draws fresh randomness every time it compiles, and that
//! randomness is inside the digest the co-owners sign, so the job that compiled the request ends
//! holding it (`ProofStep::Held`) and a later job resumes exactly that request
//! (`ProofJob::resumed`).
//!
//! What is held: the `CallSet` digest, the pool nonce the invocation was fixed at, the proving
//! block, and the bound `compile_actions` calldata, which carries the viewing key at index 1. The
//! calldata leaves the core only redacted: the key slot, and only that slot, replaced by the
//! wallet's marker felt. Redacting refuses a calldata where the key or the marker appears anywhere
//! else (the extension replaces every occurrence, so a felt equal to the key in, say, a recipient
//! field would come back as the key: starknet-innovation/bramble#1073); restoring puts the key
//! back at that one slot and refuses a marker anywhere else.
//!
//! On resume the restored calldata must hash to the held digest and bind to the reviewed actions
//! again. The nonce and the proving block are not authenticated, as in the extension (the held
//! record is the wallet's own storage): a wrong one cannot move value, since the proof is still of
//! the same bound calldata and either fails at the prover or is rejected by the pool's own checks.

use std::fmt;

use crate::scrub::scrubbed;
use crate::{Felt, SecretFelt};

/// Where `compile_actions(user, viewing_key, actions)` keeps the key.
const KEY_SLOT: usize = 1;

/// A held proof as the job ends with it. The calldata HOLDS THE VIEWING KEY: a wallet keeps only
/// [`HeldProof::redact`]'s output. Its `Debug` is redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct HeldProof {
    /// The `CallSet` digest the co-owners sign.
    pub digest: Felt,
    /// The pool nonce the invocation is built at.
    pub nonce: Felt,
    /// The block the proof is made against.
    pub proving_block: u64,
    calldata: Vec<SecretFelt>,
}

/// A held proof as the wallet that compiled it stores it, on that device only: the calldata with
/// the key slot replaced by the wallet's marker. What co-owners receive is the redacted calldata
/// and the digest, never the nonce or the block. The viewing key is not in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedHeldProof {
    pub digest: Felt,
    pub nonce: Felt,
    pub proving_block: u64,
    /// `compile_actions` with `marker` at index 1.
    pub calldata: Vec<Felt>,
}

impl HeldProof {
    pub(super) fn new(
        digest: Felt,
        nonce: Felt,
        proving_block: u64,
        calldata: Vec<SecretFelt>,
    ) -> Self {
        Self {
            digest,
            nonce,
            proving_block,
            calldata,
        }
    }

    /// The record with the key slot replaced by `marker`. `None` when the calldata has no key
    /// slot, `marker` is the key, or the key or `marker` appears anywhere but that slot.
    pub fn redact(&self, marker: &Felt) -> Option<RedactedHeldProof> {
        scrubbed(|| {
            let key = self.calldata.get(KEY_SLOT)?;
            let clean = self.calldata.iter().enumerate().all(|(at, value)| {
                value != marker && (at == KEY_SLOT || value != key.expose_secret())
            });
            if !clean {
                return None;
            }
            let calldata = self
                .calldata
                .iter()
                .enumerate()
                .map(|(at, value)| {
                    if at == KEY_SLOT {
                        *marker
                    } else {
                        *value.expose_secret()
                    }
                })
                .collect();
            Some(RedactedHeldProof {
                digest: self.digest,
                nonce: self.nonce,
                proving_block: self.proving_block,
                calldata,
            })
        })
    }

    /// The bound `compile_actions` calldata. Secret: it holds the viewing key.
    pub fn calldata(&self) -> &[SecretFelt] {
        &self.calldata
    }
}

impl RedactedHeldProof {
    /// The held proof with `key` back at the key slot ([`restore_calldata`]). Whether it still
    /// hashes to its digest is the resuming job's check.
    pub(super) fn restore(&self, key: &SecretFelt, marker: &Felt) -> Option<HeldProof> {
        let calldata = restore_calldata(&self.calldata, key, marker)?;
        Some(HeldProof::new(
            self.digest,
            self.nonce,
            self.proving_block,
            calldata,
        ))
    }
}

/// Redacted `compile_actions` calldata (a held record's, or the calls a co-owner shares) with
/// `key` back at the key slot. `None` unless that slot holds `marker`, no other felt is `marker`
/// or `key`, and `marker` is not `key`.
pub fn restore_calldata(
    redacted: &[Felt],
    key: &SecretFelt,
    marker: &Felt,
) -> Option<Vec<SecretFelt>> {
    scrubbed(|| {
        let clean = redacted.get(KEY_SLOT) == Some(marker)
            && key != marker
            && redacted
                .iter()
                .enumerate()
                .all(|(at, value)| key != value && (at == KEY_SLOT || value != marker));
        if !clean {
            return None;
        }
        let mut calldata = Vec::with_capacity(redacted.len());
        calldata.extend(redacted.iter().enumerate().map(|(at, value)| {
            if at == KEY_SLOT {
                key.clone()
            } else {
                SecretFelt::new(*value)
            }
        }));
        Some(calldata)
    })
}

impl fmt::Debug for HeldProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeldProof")
            .field("digest", &self.digest)
            .field("nonce", &self.nonce)
            .field("proving_block", &self.proving_block)
            .field(
                "calldata",
                &format_args!("[redacted {} felts]", self.calldata.len()),
            )
            .finish()
    }
}

/// The public scope a pool CallSet signs over.
pub struct CallSetScope {
    pub account: Felt,
    pub pool: Felt,
    pub chain: Felt,
}

/// The decoded actions of a co-signer's CallSet, when its restored calldata hashes to `digest`.
pub(super) fn decoded_call_set(
    scope: &CallSetScope,
    redacted: &[Felt],
    key: &SecretFelt,
    marker: &Felt,
    digest: &Felt,
) -> Option<Vec<super::pool_actions::PoolAction>> {
    use super::call_set::{call_set_hash, COMPILE_ACTIONS};
    use super::pool_actions::decode_compile_actions;

    let calldata = restore_calldata(redacted, key, marker)?;
    let CallSetScope {
        account,
        pool,
        chain,
    } = scope;
    if call_set_hash(account, pool, COMPILE_ACTIONS, &calldata, chain) != *digest {
        return None;
    }
    decode_compile_actions(&calldata, account, key)
}

fn binds(
    scope: &CallSetScope,
    decoded: &[super::pool_actions::PoolAction],
    actions: &[super::proof::ReviewedAction],
) -> bool {
    super::pool_actions::matches_review(
        decoded,
        actions,
        &scope.account,
        &super::compiler::Contracts {
            pool: scope.pool,
            anonymizer: None,
        },
    )
}

/// Reconstructs and checks a co-signer's CallSet. The reviewed actions must match
/// the decoded pool calls exactly, subject to the same change rules as preparation.
pub fn matches_call_set(
    scope: &CallSetScope,
    redacted: &[Felt],
    key: &SecretFelt,
    marker: &Felt,
    digest: &Felt,
    actions: &[super::proof::ReviewedAction],
) -> bool {
    decoded_call_set(scope, redacted, key, marker, digest)
        .is_some_and(|decoded| binds(scope, &decoded, actions))
}

/// A relayed send or unshield's CallSet (the extension's `proveRelay`): the reviewed `action` and
/// one more withdrawal, the relay's fee, which a co-owner's authorization does not name. Returns
/// that fee when the CallSet checks as [`matches_call_set`] does over `[action, fee]` for exactly
/// one fee: a withdrawal out of the account, in a nonzero amount that fits a `u128`. The caller
/// shows it; the proposer also holds it to the quote it froze.
pub fn relay_call_set_fee(
    scope: &CallSetScope,
    redacted: &[Felt],
    key: &SecretFelt,
    marker: &Felt,
    digest: &Felt,
    action: &super::proof::ReviewedAction,
) -> Option<crate::send::proof_relay::FeeWithdrawal> {
    use super::pool_actions::PoolAction;
    use super::proof::ReviewedAction;
    use crate::send::proof_relay::FeeWithdrawal;

    let decoded = decoded_call_set(scope, redacted, key, marker, digest)?;
    let mut fees: Vec<FeeWithdrawal> = Vec::new();
    for found in &decoded {
        let PoolAction::Withdraw {
            recipient,
            token,
            amount,
        } = found
        else {
            continue;
        };
        let Ok(amount) = u128::try_from(*amount) else {
            continue;
        };
        let fee = FeeWithdrawal {
            token: *token,
            recipient: *recipient,
            amount,
        };
        if amount == 0 || *recipient == scope.account || fees.contains(&fee) {
            continue;
        }
        let candidate = ReviewedAction::Withdraw {
            token: fee.token,
            recipient: fee.recipient,
            amount: Felt::from(fee.amount),
        };
        if binds(scope, &decoded, &[action.clone(), candidate]) {
            fees.push(fee);
        }
    }
    match fees.as_slice() {
        [fee] => Some(*fee),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: Felt = Felt::from_hex_unchecked("0xabc");
    const MARKER: Felt = Felt::from_hex_unchecked("0x7265646163746564");

    fn held(calldata: &[Felt]) -> HeldProof {
        HeldProof::new(
            Felt::from(0xd1u64),
            Felt::from(0x2au64),
            100,
            calldata.iter().copied().map(SecretFelt::new).collect(),
        )
    }

    fn plain(held: &HeldProof) -> Vec<Felt> {
        held.calldata().iter().map(|v| *v.expose_secret()).collect()
    }

    #[test]
    fn redacts_only_the_key_slot_and_restores_it() {
        let calldata = [Felt::from(7u64), KEY, Felt::TWO, Felt::THREE];
        let redacted = held(&calldata).redact(&MARKER).unwrap();
        assert_eq!(
            redacted.calldata,
            [Felt::from(7u64), MARKER, Felt::TWO, Felt::THREE]
        );
        let restored = redacted.restore(&SecretFelt::new(KEY), &MARKER).unwrap();
        assert_eq!(plain(&restored), calldata);
        assert_eq!(restored, held(&calldata));
        assert!(!format!("{restored:?}").contains("abc"));
    }

    #[test]
    fn redact_refuses_the_key_or_marker_outside_the_slot() {
        let key_twice = [Felt::from(7u64), KEY, KEY];
        let marker_present = [Felt::from(7u64), KEY, MARKER];
        let no_slot = [Felt::from(7u64)];
        for calldata in [&key_twice[..], &marker_present, &no_slot] {
            assert_eq!(held(calldata).redact(&MARKER), None, "{calldata:?}");
        }
        assert_eq!(held(&[Felt::ONE, KEY]).redact(&KEY), None);
    }

    #[test]
    fn restore_refuses_a_marker_outside_the_slot_or_the_key_anywhere() {
        let key = SecretFelt::new(KEY);
        let good = held(&[Felt::from(7u64), KEY, Felt::TWO])
            .redact(&MARKER)
            .unwrap();
        let mut marker_twice = good.clone();
        marker_twice.calldata[2] = MARKER;
        let mut key_elsewhere = good.clone();
        key_elsewhere.calldata[2] = KEY;
        let mut slot_moved = good.clone();
        slot_moved.calldata.swap(1, 2);
        for record in [marker_twice, key_elsewhere, slot_moved] {
            assert_eq!(record.restore(&key, &MARKER), None, "{record:?}");
        }
        assert_eq!(good.restore(&SecretFelt::new(MARKER), &MARKER), None);
        assert_eq!(good.restore(&key, &Felt::from(9u64)), None);
    }

    mod relay {
        use super::super::*;
        use crate::privacy::call_set::{call_set_hash, COMPILE_ACTIONS};
        use crate::privacy::proof::ReviewedAction;

        const ACCOUNT: Felt = Felt::from_hex_unchecked("0x123");
        const BOB: Felt = Felt::from_hex_unchecked("0xb0b");
        const RELAY: Felt = Felt::from_hex_unchecked("0x7e1a");
        const STRK: Felt = Felt::from_hex_unchecked("0x5717");
        const KEY: Felt = Felt::from_hex_unchecked("0x654321");
        const MARKER: Felt = Felt::from_hex_unchecked("0x7265646163746564");
        const SCOPE: CallSetScope = CallSetScope {
            account: ACCOUNT,
            pool: Felt::from_hex_unchecked("0x9001"),
            chain: Felt::from_hex_unchecked("0x534e5f4d41494e"),
        };

        // `pool_actions_tests.rs`'s builders: `[variant, ...members]`.
        fn f(value: u128) -> Felt {
            Felt::from(value)
        }
        fn use_note() -> Vec<Felt> {
            vec![f(6), f(8), STRK, f(0)]
        }
        fn note(recipient: Felt, amount: u128) -> Vec<Felt> {
            vec![f(3), recipient, f(9), STRK, f(amount), f(2), f(4)]
        }
        fn withdraw(recipient: Felt, amount: u128) -> Vec<Felt> {
            vec![f(7), recipient, STRK, f(amount), f(6)]
        }

        /// The redacted calldata and its digest.
        fn call_set(actions: &[Vec<Felt>]) -> (Vec<Felt>, Felt) {
            let mut calldata = vec![ACCOUNT, KEY, f(actions.len() as u128)];
            calldata.extend(actions.iter().flatten());
            let secret: Vec<_> = calldata.iter().copied().map(SecretFelt::new).collect();
            let digest = call_set_hash(
                &ACCOUNT,
                &SCOPE.pool,
                COMPILE_ACTIONS,
                &secret,
                &SCOPE.chain,
            );
            calldata[1] = MARKER;
            (calldata, digest)
        }

        fn fee(actions: &[Vec<Felt>], action: &ReviewedAction) -> Option<(Felt, Felt, u128)> {
            let (calldata, digest) = call_set(actions);
            relay_call_set_fee(
                &SCOPE,
                &calldata,
                &SecretFelt::new(KEY),
                &MARKER,
                &digest,
                action,
            )
            .map(|fee| (fee.token, fee.recipient, fee.amount))
        }

        fn unshield(amount: u128) -> ReviewedAction {
            ReviewedAction::Withdraw {
                token: STRK,
                recipient: BOB,
                amount: f(amount),
            }
        }

        #[test]
        fn finds_the_one_fee_beside_the_reviewed_action() {
            let send = ReviewedAction::Transfer {
                token: STRK,
                recipient: BOB,
                amount: f(100),
            };
            let sent = [
                use_note(),
                note(BOB, 100),
                withdraw(RELAY, 5),
                note(ACCOUNT, 3),
            ];
            assert_eq!(fee(&sent, &send), Some((STRK, RELAY, 5)));
            let out = [use_note(), withdraw(BOB, 100), withdraw(RELAY, 5)];
            assert_eq!(fee(&out, &unshield(100)), Some((STRK, RELAY, 5)));
            // A fee to the same party as the unshield is still one fee.
            let same = [use_note(), withdraw(BOB, 100), withdraw(BOB, 5)];
            assert_eq!(fee(&same, &unshield(100)), Some((STRK, BOB, 5)));
            // The digest covers it: matching over `[action, fee]` agrees.
            let (calldata, digest) = call_set(&out);
            let fee = ReviewedAction::Withdraw {
                token: STRK,
                recipient: RELAY,
                amount: f(5),
            };
            assert!(matches_call_set(
                &SCOPE,
                &calldata,
                &SecretFelt::new(KEY),
                &MARKER,
                &digest,
                &[unshield(100), fee]
            ));
        }

        #[test]
        fn refuses_no_fee_two_fees_or_a_changed_action_or_digest() {
            for actions in [
                vec![use_note(), withdraw(BOB, 100)],
                vec![
                    use_note(),
                    withdraw(BOB, 100),
                    withdraw(RELAY, 5),
                    withdraw(BOB, 1),
                ],
                vec![use_note(), withdraw(BOB, 100), withdraw(RELAY, 0)],
                vec![use_note(), withdraw(BOB, 100), withdraw(ACCOUNT, 5)],
                vec![use_note(), withdraw(BOB, 99), withdraw(RELAY, 5)],
                vec![
                    use_note(),
                    withdraw(BOB, 100),
                    withdraw(RELAY, 5),
                    note(RELAY, 1),
                ],
            ] {
                assert_eq!(fee(&actions, &unshield(100)), None, "{actions:?}");
            }
            let (calldata, digest) =
                call_set(&[use_note(), withdraw(BOB, 100), withdraw(RELAY, 5)]);
            let key = SecretFelt::new(KEY);
            let wrong = digest + Felt::ONE;
            assert!(
                relay_call_set_fee(&SCOPE, &calldata, &key, &MARKER, &wrong, &unshield(100))
                    .is_none()
            );
            let other = SecretFelt::new(Felt::from(7u64));
            assert!(relay_call_set_fee(
                &SCOPE,
                &calldata,
                &other,
                &MARKER,
                &digest,
                &unshield(100)
            )
            .is_none());
        }
    }
}
