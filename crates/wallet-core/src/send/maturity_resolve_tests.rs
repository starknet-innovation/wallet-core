//! Every branch of the release rule, mined from the extension's `maturity-resolution.test.ts`,
//! `maturity-release.test.ts`, `maturity-relay-release.test.ts` and
//! `maturity-review-fixes.test.ts`, with each RPC answer scripted.

use serde_json::{json, Value};

use super::*;
use crate::host::testing::Memory;
use crate::send::maturity::SignedSubmission;
use crate::send::maturity_store::tests::{scope, signed, submitted, unsigned};

const DEPTH: u64 = 10;

fn f(value: u64) -> Felt {
    Felt::from(value)
}

fn ok(value: Value) -> Option<Answer> {
    Some(Answer::Result(value))
}

fn not_found() -> Option<Answer> {
    Some(Answer::Error {
        code: Some(29),
        text: "transaction hash not found".into(),
        reason: None,
    })
}

fn claim(record: MaturityRecord) -> Claim {
    match record {
        MaturityRecord::Submitting(claim) => claim,
        other => panic!("{other:?}"),
    }
}

/// Runs a resolution against `node`, returning its verdict and every read it made.
fn run(
    claim: Claim,
    owned: bool,
    mut node: impl FnMut(&ResolveRead) -> Option<Answer>,
) -> (Resolution, Vec<ResolveRead>) {
    let mut resolver = Resolver::new(&scope(), claim, owned, DEPTH);
    let mut reads = Vec::new();
    let mut step = resolver.start();
    loop {
        match step {
            ResolveStep::Done(resolution) => return (resolution, reads),
            ResolveStep::Read(read) => {
                let answer = node(&read);
                reads.push(read);
                assert!(reads.len() < 200, "the resolution must stop");
                step = resolver.on_reply(answer);
            }
        }
    }
}

/// A node for a signed write: scripted status answers in order, then not-found; the tip and
/// the nonce fixed.
fn signed_node(
    statuses: Vec<Option<Answer>>,
    tip: u64,
    nonce: Value,
) -> impl FnMut(&ResolveRead) -> Option<Answer> {
    let mut statuses = statuses.into_iter();
    move |read| match read {
        ResolveRead::Status(_) => statuses.next().unwrap_or_else(not_found),
        ResolveRead::BlockNumber => ok(json!(tip)),
        ResolveRead::NonceAt { .. } => ok(nonce.clone()),
        other => panic!("{other:?}"),
    }
}

fn status(finality: &str, execution: Option<&str>) -> Option<Answer> {
    let mut value = json!({ "finality_status": finality });
    if let Some(execution) = execution {
        value["execution_status"] = json!(execution);
    }
    ok(value)
}

const UNRESOLVED: Resolution = Resolution::Refused(MaturityRefusal::Unresolved);

#[test]
fn a_write_the_node_knows_is_followed_without_its_nonce() {
    for (answer, verdict) in [
        (
            status("ACCEPTED_ON_L2", Some("SUCCEEDED")),
            Resolution::Landed(f(0x456)),
        ),
        (
            status("ACCEPTED_ON_L1", Some("REVERTED")),
            Resolution::Landed(f(0x456)),
        ),
        (
            status("PRE_CONFIRMED", Some("REVERTED")),
            Resolution::Landed(f(0x456)),
        ),
        (
            status("PRE_CONFIRMED", Some("SUCCEEDED")),
            Resolution::InFlight(f(0x456)),
        ),
        (status("RECEIVED", None), Resolution::InFlight(f(0x456))),
        (
            status("SOMETHING_NEW", None),
            Resolution::InFlight(f(0x456)),
        ),
        (status("REJECTED", None), Resolution::Dropped(f(0x456))),
    ] {
        let (resolution, reads) = run(
            claim(signed(0x456)),
            false,
            signed_node(vec![answer], 100, json!("0x6")),
        );
        assert_eq!(resolution, verdict);
        assert_eq!(reads, [ResolveRead::Status(f(0x456))]);
    }
}

#[test]
fn a_dropped_write_is_released_only_past_its_spent_nonce_and_a_second_miss() {
    let node = signed_node(vec![not_found(), not_found()], 100, json!("0x6"));
    let (resolution, reads) = run(claim(signed(0x456)), false, node);
    assert_eq!(resolution, Resolution::Dropped(f(0x456)));
    assert_eq!(
        reads,
        [
            ResolveRead::Status(f(0x456)),
            ResolveRead::BlockNumber,
            ResolveRead::NonceAt {
                address: f(0xdef),
                block: 90
            },
            ResolveRead::Status(f(0x456)),
        ]
    );
    // A decimal string canonicalizes to a field element, as `BigInt` reads it.
    let node = signed_node(vec![not_found(), not_found()], 100, json!("6"));
    assert_eq!(
        run(claim(signed(0x456)), false, node).0,
        Resolution::Dropped(f(0x456))
    );
    // A lagging first lookup that the second one corrects is followed, never released.
    let found = status("ACCEPTED_ON_L2", Some("SUCCEEDED"));
    let node = signed_node(vec![not_found(), found], 100, json!("0x6"));
    assert_eq!(
        run(claim(signed(0x456)), false, node).0,
        Resolution::Landed(f(0x456))
    );
}

#[test]
fn a_write_whose_outcome_cannot_be_proven_stays_closed() {
    let field_overflow = format!("0x{}", "f".repeat(64));
    for (statuses, tip, nonce, reads) in [
        // Nonce unspent: equal to the write's.
        (vec![not_found()], 100, json!("0x5"), 3),
        (vec![not_found()], 100, json!("0x4"), 3),
        // A nonce that is not a field element, or not a string.
        (vec![not_found()], 100, json!(field_overflow), 3),
        (vec![not_found()], 100, json!(6), 3),
        (vec![not_found()], 100, json!("-6"), 3),
        // A chain too young for a block `DEPTH` deep.
        (vec![not_found()], 9, json!("0x6"), 2),
        // No reply, another node error, a null status.
        (vec![None], 100, json!("0x6"), 1),
        (
            vec![Some(Answer::Error {
                code: Some(-32603),
                text: "internal".into(),
                reason: None,
            })],
            100,
            json!("0x6"),
            1,
        ),
        (vec![ok(Value::Null)], 100, json!("0x6"), 1),
        // The second lookup cannot be read.
        (vec![not_found(), None], 100, json!("0x6"), 4),
    ] {
        let node = signed_node(statuses, tip, nonce.clone());
        let (resolution, made) = run(claim(signed(0x456)), false, node);
        assert_eq!(resolution, UNRESOLVED, "{nonce}");
        assert_eq!(made.len(), reads, "{nonce}");
    }
    let node = |read: &ResolveRead| match read {
        ResolveRead::Status(_) => not_found(),
        _ => None,
    };
    assert_eq!(run(claim(signed(0x456)), false, node).0, UNRESOLVED);
}

#[test]
fn an_unsigned_claim_asks_the_chain_nothing_unless_it_names_slots() {
    let silent = |read: &ResolveRead| -> Option<Answer> { panic!("{read:?}") };
    let account = claim(unsigned(Some(Route::Account), None));
    assert_eq!(run(account.clone(), false, silent).0, Resolution::Unsigned);
    // A claim its own running send may still sign stays closed.
    assert_eq!(run(account, true, silent).0, UNRESOLVED);
    let relay = claim(unsigned(Some(Route::Relay), Some(vec![0x51])));
    assert_eq!(run(relay, true, silent).0, UNRESOLVED);
    for stranded in [unsigned(Some(Route::Relay), None), unsigned(None, None)] {
        let verdict = run(claim(stranded), false, silent).0;
        assert_eq!(verdict, Resolution::Refused(MaturityRefusal::Stranded));
    }
}

fn hash_of(block: u64) -> String {
    format!("0x{:x}", 0xb000 + block)
}

/// A node whose tip is `tip`, whose blocks up to `l1` are ACCEPTED_ON_L1 (none when `None`), and
/// whose pool storage answers from `values`.
fn chain(
    tip: u64,
    l1: Option<u64>,
    values: Vec<(u64, Option<Value>)>,
) -> impl FnMut(&ResolveRead) -> Option<Answer> {
    move |read| match read {
        ResolveRead::BlockNumber => ok(json!(tip)),
        ResolveRead::BlockAt(number) => {
            let final_here = l1.is_some_and(|l1| *number <= l1);
            let status = if final_here {
                "ACCEPTED_ON_L1"
            } else {
                "ACCEPTED_ON_L2"
            };
            ok(json!({"block_hash": hash_of(*number), "block_number": number, "status": status}))
        }
        ResolveRead::StorageAt { key, .. } => values
            .iter()
            .find(|(slot, _)| f(*slot) == *key)
            .map_or_else(
                || ok(json!("0x0")),
                |(_, answer)| answer.clone().map(Answer::Result),
            ),
        other => panic!("{other:?}"),
    }
}

fn relay() -> Claim {
    claim(unsigned(Some(Route::Relay), Some(vec![0x51, 0x52])))
}

fn storage_reads(reads: &[ResolveRead]) -> Vec<&ResolveRead> {
    reads
        .iter()
        .filter(|read| matches!(read, ResolveRead::StorageAt { .. }))
        .collect()
}

#[test]
fn a_relay_claim_is_released_at_the_l1_finalized_block_its_slot_reads_set_in() {
    let (resolution, reads) = run(
        relay(),
        false,
        chain(100, Some(60), vec![(0x52, Some(json!("0x1")))]),
    );
    let floor = Resolution::RelayFloor {
        slots: vec![f(0x51), f(0x52)],
        block: 60,
    };
    assert_eq!(resolution, floor);
    let slots = storage_reads(&reads);
    assert_eq!(slots.len(), 2);
    for read in slots {
        let ResolveRead::StorageAt {
            contract,
            block_hash,
            ..
        } = read
        else {
            unreachable!()
        };
        assert_eq!(
            (*contract, block_hash.as_str()),
            (f(0x123), hash_of(60).as_str())
        );
    }
    // The ceiling itself final: no search.
    let (resolution, reads) = run(
        relay(),
        false,
        chain(100, Some(95), vec![(0x51, Some(json!("0x1")))]),
    );
    assert_eq!(
        resolution,
        Resolution::RelayFloor {
            slots: vec![f(0x51), f(0x52)],
            block: 90
        }
    );
    assert_eq!(
        reads[..2],
        [ResolveRead::BlockNumber, ResolveRead::BlockAt(90)]
    );
}

#[test]
fn a_relay_claim_stays_closed_without_l1_finality_or_a_set_slot() {
    let set = || vec![(0x51, Some(json!("0x1")))];
    // Set only in blocks not yet final on L1: depth alone is not finality.
    let (resolution, reads) = run(relay(), false, chain(100, None, set()));
    assert_eq!(resolution, UNRESOLVED);
    assert!(storage_reads(&reads).is_empty());
    // Every slot zero at the finalized block.
    assert_eq!(
        run(relay(), false, chain(100, Some(60), Vec::new())).0,
        UNRESOLVED
    );
    // Shallower than the safety depth: nothing is read past the tip.
    let (resolution, reads) = run(relay(), false, chain(DEPTH - 1, Some(0), set()));
    assert_eq!((resolution, reads.len()), (UNRESOLVED, 1));
    // A failed or malformed storage read.
    for answer in [
        None,
        Some(json!(7)),
        Some(json!("not-a-felt")),
        Some(Value::Null),
    ] {
        let node = chain(100, Some(60), vec![(0x51, answer)]);
        assert_eq!(run(relay(), false, node).0, UNRESOLVED);
    }
}

#[test]
fn a_malformed_or_failed_block_read_keeps_a_relay_claim_closed() {
    let mut nope = |read: &ResolveRead| match read {
        ResolveRead::BlockNumber => ok(json!(100)),
        ResolveRead::BlockAt(number) => {
            ok(json!({"block_hash": "nope", "block_number": number, "status": "ACCEPTED_ON_L1"}))
        }
        _ => ok(json!("0x1")),
    };
    let (resolution, reads) = run(relay(), false, &mut nope);
    assert_eq!(resolution, UNRESOLVED);
    assert!(storage_reads(&reads).is_empty());
    // A block that answers under another number is not that block.
    let renumbered = |read: &ResolveRead| match read {
        ResolveRead::BlockNumber => ok(json!(100)),
        ResolveRead::BlockAt(number) => {
            ok(json!({"block_hash": "0x1", "block_number": number + 1, "status": "ACCEPTED_ON_L1"}))
        }
        _ => ok(json!("0x1")),
    };
    assert_eq!(run(relay(), false, renumbered).0, UNRESOLVED);
    let failing = |read: &ResolveRead| match read {
        ResolveRead::BlockNumber => ok(json!(100)),
        _ => None,
    };
    assert_eq!(run(relay(), false, failing).0, UNRESOLVED);
}

#[test]
fn the_finality_search_is_bounded() {
    let tip = MAX_SAFE_INTEGER;
    let (resolution, reads) = run(
        relay(),
        false,
        chain(tip, Some(5), vec![(0x51, Some(json!("0x1")))]),
    );
    assert_eq!(
        resolution,
        Resolution::RelayFloor {
            slots: vec![f(0x51), f(0x52)],
            block: 5
        }
    );
    let blocks = reads
        .iter()
        .filter(|r| matches!(r, ResolveRead::BlockAt(_)))
        .count();
    assert!(blocks <= 1 + MAX_FINALITY_PROBES as usize, "{blocks}");
}

fn seeded(record: &MaturityRecord) -> Memory {
    let memory = Memory::default();
    MaturityStore::new(&memory)
        .write(&scope(), Some(record))
        .unwrap();
    memory
}

#[test]
fn settling_applies_each_verdict_through_its_conditional_write() {
    let hash = f(0x456);
    let cases: [(
        MaturityRecord,
        Resolution,
        Option<PriorWrite>,
        Option<MaturityRecord>,
    ); 6] = [
        (signed(0x456), Resolution::Dropped(hash), None, None),
        (
            signed(0x456),
            Resolution::Landed(hash),
            Some(PriorWrite::Submitted(hash)),
            Some(submitted(0x456, None)),
        ),
        // A write still in flight keeps the marker that carries its nonce.
        (
            signed(0x456),
            Resolution::InFlight(hash),
            Some(PriorWrite::Submitted(hash)),
            Some(signed(0x456)),
        ),
        (
            unsigned(Some(Route::Account), None),
            Resolution::Unsigned,
            None,
            None,
        ),
        (
            unsigned(Some(Route::Relay), Some(vec![0x51, 0x52])),
            Resolution::RelayFloor {
                slots: vec![f(0x51), f(0x52)],
                block: 60,
            },
            Some(PriorWrite::Accepted(60)),
            Some(MaturityRecord::Released { accepted_block: 60 }),
        ),
        (signed(0x456), UNRESOLVED, None, Some(signed(0x456))),
    ];
    for (record, resolution, prior, after) in cases {
        let memory = seeded(&record);
        let store = MaturityStore::new(&memory);
        let settled = settle(&store, &scope(), resolution.clone());
        if resolution == UNRESOLVED {
            assert_eq!(settled, Err(MaturityRefusal::Unresolved));
        } else {
            assert_eq!(settled, Ok(prior), "{resolution:?}");
        }
        assert_eq!(store.read(&scope()).unwrap(), after, "{resolution:?}");
    }
}

#[test]
fn a_marker_a_newer_send_wrote_meanwhile_survives_and_refuses() {
    let newer = MaturityRecord::Submitting(Claim::Signed(SignedSubmission {
        transaction_hash: f(0x789),
        sender: f(0xdef),
        nonce: f(9),
    }));
    let hash = f(0x456);
    for resolution in [
        Resolution::Dropped(hash),
        Resolution::Landed(hash),
        Resolution::Unsigned,
        Resolution::RelayFloor {
            slots: vec![f(0x51)],
            block: 60,
        },
    ] {
        // The resolution read the old marker; a newer send journaled before it settled.
        let memory = seeded(&newer);
        let store = MaturityStore::new(&memory);
        assert_eq!(
            settle(&store, &scope(), resolution.clone()),
            Err(MaturityRefusal::Unresolved),
            "{resolution:?}"
        );
        assert_eq!(store.read(&scope()).unwrap(), Some(newer.clone()));
        // Another check that already cleared the scope lets this one proceed (L3).
        let memory = Memory::default();
        let store = MaturityStore::new(&memory);
        assert_eq!(settle(&store, &scope(), resolution), Ok(None));
    }
}
