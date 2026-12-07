use super::*;

#[test]
fn prefix_and_bound_match_the_extension() {
    assert_eq!(utf16_len(PREFIX), 39);
    assert_eq!(REASON_MAX, 260);
}

#[test]
fn keeps_a_node_limit_and_drops_dumps() {
    let reason = node_rejection_reason("  Fee\u{a0}below \n minimum ");
    assert_eq!(reason.as_deref(), Some("Fee below minimum"));
    assert_eq!(
        network_rejection_message("Fee below minimum"),
        "The network rejected this transaction: Fee below minimum."
    );
    assert_eq!(node_rejection_reason("rpc: insufficient balance"), None);
    assert_eq!(
        node_rejection_reason("l2 gas exceeded with params {}"),
        None
    );
    assert_eq!(
        node_rejection_reason("Insufficient balance, see HTTP://x"),
        None
    );
    assert_eq!(node_rejection_reason("In\u{17f}ufficient balance"), None);
    assert_eq!(node_rejection_reason("Account validation failed"), None);
}
