//! `readPqObservation` against a canned node: the pinned reads, the statuses, the re-pin, and
//! every failure ending the read with an error rather than a status.

use serde_json::{json, Value};

use super::*;

const SEPOLIA: &str = "0x534e5f5345504f4c4941";
const PQ_CLASS: &str = "0xa60c75061c9650d7f15e11e1bb687917da5bddf23a36eeddee24b2611d6754";
const LEGACY: &str = "0x11c4e33b11eae2f9d15a04b580ce9b925f37ce863990508e079a1dedbc35908";
const OZ: &str = "0x1d1777db36cdd06dd62cfde77b1b6ae06412af95d57a13dc40ac77b8a702381";

fn fresh() -> PqObservationRead {
    let classes = [PQ_CLASS, LEGACY].map(|c| Felt::from_hex(c).unwrap());
    PqObservationRead::new(NetworkId::Sepolia, Felt::from(0x123u32), classes.to_vec())
}

/// Sends `reply` (a `result` or an `error` object) to the pending request; returns what it sent.
fn answer(read: &mut PqObservationRead, reply: Value) -> Value {
    let request = read.next_request().unwrap();
    let mut body = json!({ "jsonrpc": "2.0", "id": request.id });
    body.as_object_mut()
        .unwrap()
        .extend(reply.as_object().unwrap().clone());
    read.accept_response(request.id, &body.to_string()).unwrap();
    serde_json::from_str(&request.body).unwrap()
}

fn ok(read: &mut PqObservationRead, result: Value) -> Value {
    answer(read, json!({ "result": result }))
}

fn pinned() -> PqObservationRead {
    let mut read = fresh();
    assert_eq!(ok(&mut read, json!(SEPOLIA))["method"], "starknet_chainId");
    let sent = ok(
        &mut read,
        json!({ "block_hash": "0xabc", "block_number": 7 }),
    );
    assert_eq!(sent["method"], "starknet_blockHashAndNumber");
    read
}

fn observed(read: &PqObservationRead) -> PqObservation {
    assert!(read.finished());
    read.outcome().unwrap().unwrap()
}

fn failed(read: &PqObservationRead) {
    assert!(read.finished());
    assert!(read.outcome().unwrap().is_err());
}

#[test]
fn reads_class_scheme_mode_and_key_at_one_pinned_block() {
    for class in [PQ_CLASS, LEGACY] {
        let mut read = pinned();
        let sent = ok(&mut read, json!(class));
        assert_eq!(sent["params"]["block_id"]["block_hash"], "0xabc");
        let sent = ok(&mut read, json!(["0x2"]));
        let scheme_selector = felt::canonical(&selector("get_pq_scheme"));
        assert_eq!(
            sent["params"]["request"]["entry_point_selector"],
            scheme_selector
        );
        assert_eq!(sent["params"]["block_id"]["block_hash"], "0xabc");
        ok(&mut read, json!(["0x1"]));
        assert!(read.outcome().is_none());
        let sent = ok(&mut read, json!(["0x2", "0x11", "0x22"]));
        let key_selector = felt::canonical(&selector("get_pq_public_key"));
        assert_eq!(
            sent["params"]["request"]["entry_point_selector"],
            key_selector
        );
        assert_eq!(
            observed(&read),
            PqObservation::Protected {
                scheme: PqScheme::Falcon,
                mode: PqMode::Hybrid,
                key: vec![Felt::from(0x11u32), Felt::from(0x22u32)],
            }
        );
        assert!(read.next_request().is_none());
    }
}

#[test]
fn another_class_or_an_unset_scheme_is_unprotected() {
    let mut read = pinned();
    ok(&mut read, json!(OZ));
    assert_eq!(observed(&read), PqObservation::Unprotected);

    for (scheme, mode) in [
        (json!(["0x0"]), json!(["0x1"])),
        (json!([]), json!(["0x1"])),
        (json!(["0x1"]), json!(["0x3"])),
    ] {
        let mut read = pinned();
        ok(&mut read, json!(PQ_CLASS));
        ok(&mut read, scheme);
        ok(&mut read, mode);
        assert_eq!(observed(&read), PqObservation::Unprotected);
    }
}

#[test]
fn undeployed_only_on_contract_not_found_or_a_zero_class() {
    let mut read = pinned();
    answer(
        &mut read,
        json!({ "error": { "code": 20, "message": "Contract not found" } }),
    );
    assert_eq!(observed(&read), PqObservation::Undeployed);
    let mut read = pinned();
    ok(&mut read, json!("0x0"));
    assert_eq!(observed(&read), PqObservation::Undeployed);
}

#[test]
fn re_pins_a_block_the_node_does_not_know_at_most_three_times() {
    let missing = json!({ "error": { "code": 24, "message": "Block not found" } });
    let mut read = pinned();
    ok(&mut read, json!(PQ_CLASS));
    answer(&mut read, missing.clone());
    assert!(!read.finished());
    let sent = ok(
        &mut read,
        json!({ "block_hash": "0xdef", "block_number": 8 }),
    );
    assert_eq!(sent["method"], "starknet_blockHashAndNumber");
    let sent = ok(&mut read, json!(PQ_CLASS));
    assert_eq!(sent["params"]["block_id"]["block_hash"], "0xdef");
    answer(&mut read, missing.clone());
    ok(
        &mut read,
        json!({ "block_hash": "0xdef", "block_number": 8 }),
    );
    answer(&mut read, missing);
    failed(&read);
}

#[test]
fn every_other_answer_fails_the_read() {
    let node_error = json!({ "error": { "code": -32603, "message": "Internal error" } });
    // A wrong chain, a bad pin, a node error at the class, scheme or key, a malformed key.
    let mut read = fresh();
    ok(&mut read, json!("0x534e5f4d41494e"));
    failed(&read);
    let mut read = fresh();
    ok(&mut read, json!(SEPOLIA));
    ok(&mut read, json!({ "block_hash": "0x0", "block_number": 7 }));
    failed(&read);
    let mut read = pinned();
    answer(&mut read, node_error.clone());
    failed(&read);
    let mut read = pinned();
    ok(&mut read, json!(PQ_CLASS));
    answer(&mut read, node_error);
    failed(&read);
    for key in [
        json!(["0x3", "0x11", "0x22"]),
        json!([]),
        json!(["0x1", "zz"]),
    ] {
        let mut read = pinned();
        ok(&mut read, json!(PQ_CLASS));
        ok(&mut read, json!(["0x1"]));
        ok(&mut read, json!(["0x1"]));
        ok(&mut read, key);
        failed(&read);
    }
    let mut read = pinned();
    let request = read.next_request().unwrap();
    assert!(read.accept_response(request.id + 1, "{}").is_err());
    assert!(!read.finished(), "a stray id leaves the read pending");
    read.transport_failed(request.id);
    failed(&read);
}

#[test]
fn the_longest_read_stays_inside_its_ids() {
    let missing = json!({ "error": { "code": 24, "message": "Block not found" } });
    let classes = vec![Felt::from_hex(PQ_CLASS).unwrap()];
    let mut read = PqObservationRead::starting_at(NetworkId::Sepolia, Felt::ONE, classes, 100);
    assert_eq!(read.next_request().unwrap().id, 100);
    ok(&mut read, json!(SEPOLIA));
    for attempt in 0..PINNED_READ_ATTEMPTS {
        ok(
            &mut read,
            json!({ "block_hash": "0xabc", "block_number": 7 }),
        );
        ok(&mut read, json!(PQ_CLASS));
        ok(&mut read, json!(["0x1"]));
        ok(&mut read, json!(["0x1"]));
        if attempt + 1 < PINNED_READ_ATTEMPTS {
            answer(&mut read, missing.clone());
        } else {
            ok(&mut read, json!(["0x2", "0x11", "0x22"]));
        }
    }
    assert!(matches!(observed(&read), PqObservation::Protected { .. }));
    // Sixteen requests, the last taking the range's last id.
    assert_eq!(read.next_id, 100 + MAX_REQUESTS);
}
