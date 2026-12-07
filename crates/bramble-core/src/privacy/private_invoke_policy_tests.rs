use super::*;
use wallet_core::privacy::proof::CollectPolicy;
use wallet_core::send::calls::Call;

const ACCOUNT: &str = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcde";
const ETH: &str = "0x049d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7";
const CONTACT: &str = "0x777aa7890abcdef1234567890abcdef1234567890abcdef1234567890aabbcc";
// The contact's visible `0x` + four and last four, a different account.
const CONTACT_TWIN: &str = "0x777a9999999999999999999999999999999999999999999999999999999bbcc";
const STRANGER: &str = "0x0456000000000000000000000000000000000000000000000000000000000456";

fn felt(value: &str) -> Felt {
    Felt::from_hex(value).unwrap()
}

fn shadow(entrypoint: &str, calldata: &[&str]) -> ReviewedAction {
    ReviewedAction::ShadowInvoke {
        dapp_name: Felt::ONE,
        nonce: Felt::ZERO,
        calls: vec![Call {
            contract_address: felt(ETH),
            entrypoint: entrypoint.into(),
            calldata: calldata.iter().map(|value| felt(value)).collect(),
        }],
        collect: CollectPolicy::All,
    }
}

fn flat(calldata: Vec<InvokeArg>) -> ReviewedAction {
    ReviewedAction::Invoke {
        contract: felt(STRANGER),
        calldata,
    }
}

fn poisoned_for(action: ReviewedAction) -> bool {
    let tokens = [TokenInfo {
        address: ETH.into(),
        decimals: 18,
        name: "Ether".into(),
        symbol: "ETH".into(),
    }];
    poisoned(&[action], &felt(ACCOUNT), &[felt(CONTACT)], &tokens)
}

#[test]
fn a_shadow_approve_to_a_lookalike_spender_is_poisoned() {
    assert!(poisoned_for(shadow(
        "approve",
        &[CONTACT_TWIN, "0x64", "0x0"]
    )));
}

#[test]
fn a_shadow_operator_grant_to_a_lookalike_is_poisoned() {
    assert!(poisoned_for(shadow(
        "set_approval_for_all",
        &[CONTACT_TWIN, "0x1"]
    )));
}

#[test]
fn a_flat_invoke_carrying_a_lookalike_felt_is_poisoned() {
    assert!(poisoned_for(flat(vec![
        InvokeArg::Felt(Felt::from(5u8)),
        InvokeArg::Felt(felt(CONTACT_TWIN)),
    ])));
}

// The extension probes a deposit's recipient when it names one.
#[test]
fn a_deposit_to_a_lookalike_is_poisoned() {
    let deposit = |recipient| ReviewedAction::Deposit {
        token: felt(ETH),
        amount: Felt::ONE,
        recipient,
    };
    assert!(poisoned_for(deposit(Some(felt(CONTACT_TWIN)))));
    assert!(!poisoned_for(deposit(Some(felt(CONTACT)))));
    assert!(!poisoned_for(deposit(None)));
}

#[test]
fn honest_grants_revokes_and_placeholders_are_not_poisoned() {
    assert!(!poisoned_for(shadow("approve", &[CONTACT, "0x64", "0x0"])));
    assert!(!poisoned_for(shadow(
        "set_approval_for_all",
        &[STRANGER, "0x1"]
    )));
    // Taking a lookalike's reach away on a tracked token is never refused.
    assert!(!poisoned_for(shadow(
        "approve",
        &[CONTACT_TWIN, "0x0", "0x0"]
    )));
    assert!(!poisoned_for(flat(vec![
        InvokeArg::Felt(felt(CONTACT)),
        InvokeArg::Felt(Felt::from(5u8)),
        InvokeArg::PoolAddress,
        InvokeArg::OpenNoteId(0),
    ])));
}
