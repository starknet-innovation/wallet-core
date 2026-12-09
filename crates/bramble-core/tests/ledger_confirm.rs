//! Audit L8: a Ledger key is stored only once the device shows it (`getPubKey`, P1 1) and the
//! person approves it there, and only when it is the key they picked.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::send_support;

use bramble_core::ledger::LedgerScheme;
use bramble_core::{
    AccountFamily, CoreError, LedgerAccountRequest, LedgerConfirmStep, LedgerKeyConfirmation,
    NetworkId,
};
use send_support::{confirmed, empty_core, PASSWORD};
use starknet_wallet_core::Felt;

/// The published phrase's OpenZeppelin account 0 public key.
const KEY_0: &str = "0x426212993d56613e1886a4cbc5b58810570023581c2aab0b423277776b79d2e";

fn oz_0() -> LedgerAccountRequest {
    LedgerAccountRequest {
        network: NetworkId::Sepolia,
        family: AccountFamily::OpenZeppelin,
        scheme: LedgerScheme::Bramble,
        account_index: 0,
        public_key_x: KEY_0.into(),
    }
}

/// `getPubKey` with P1 1 at `oz_0`'s path: the device shows the key and waits for the person.
const CONFIRM_OZ_0: &str = "5a0101001880000a55c741e9c9abcee7db800000008000000000000000";

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn key_reply(key: &str) -> Vec<u8> {
    let x = Felt::from_hex(key).unwrap().to_bytes_be();
    [&[0x04][..], &x, &[0x44; 32], &[0x90, 0x00]].concat()
}

/// What `create_ledger_wallet` makes of a confirmation the device answered with `reply`, and the
/// step it ended on (audit L8).
fn store_after(reply: Option<Vec<u8>>) -> (LedgerConfirmStep, Result<(), CoreError>) {
    let (_dir, _clock, core) = empty_core();
    let confirmation = LedgerKeyConfirmation::new(oz_0()).unwrap();
    let step = match reply {
        Some(reply) => {
            assert_eq!(
                confirmation.start(),
                LedgerConfirmStep::Send {
                    apdu: hex(CONFIRM_OZ_0)
                }
            );
            confirmation.reply(reply)
        }
        None => LedgerConfirmStep::Refused {
            reason: "not started".into(),
        },
    };
    let stored = core
        .create_ledger_wallet(PASSWORD.into(), confirmation, Vec::new())
        .map(|_| ());
    (step, stored)
}

#[test]
fn only_a_key_the_person_confirmed_on_the_device_is_stored() {
    // Approved, and the key the person picked: stored.
    let (step, stored) = store_after(Some(key_reply(KEY_0)));
    assert_eq!(step, LedgerConfirmStep::Confirmed);
    stored.unwrap();
    // The device approved another key: not the device the key was read from.
    let (step, stored) = store_after(Some(key_reply("0x1236")));
    assert_eq!(
        step,
        LedgerConfirmStep::Refused {
            reason: "wrong-device".into()
        }
    );
    assert!(matches!(stored, Err(CoreError::InvalidInput { .. })));
    // Refused on the device (`SW_DENY`).
    let (step, stored) = store_after(Some(vec![0x69, 0x85]));
    assert_eq!(
        step,
        LedgerConfirmStep::Refused {
            reason: "rejected-on-device".into()
        }
    );
    assert!(matches!(stored, Err(CoreError::InvalidInput { .. })));
    // Never shown on the device: nothing to store.
    let (_, stored) = store_after(None);
    assert!(matches!(stored, Err(CoreError::InvalidInput { .. })));
}

#[test]
fn a_confirmation_answers_one_reply() {
    let confirmation = LedgerKeyConfirmation::new(oz_0()).unwrap();
    let ended = LedgerConfirmStep::Refused {
        reason: "unexpected-device-error".into(),
    };
    // A reply before the APDU went out ends it.
    assert_eq!(confirmation.reply(key_reply(KEY_0)), ended);
    assert_eq!(confirmation.start(), ended);
    // A second reply after `Confirmed` withdraws it: nothing may be stored from it.
    let confirmation = confirmed(oz_0());
    assert_eq!(confirmation.reply(key_reply(KEY_0)), ended);
    let (_dir, _clock, core) = empty_core();
    assert!(core
        .create_ledger_wallet(PASSWORD.into(), confirmation, Vec::new())
        .is_err());
}
