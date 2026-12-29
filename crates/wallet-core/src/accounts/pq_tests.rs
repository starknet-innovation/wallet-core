//! The extension's `post-quantum.test.ts` and `post-quantum-account.test.ts` layout cases, and
//! the keys Krusty derives for the parity phrase.

use super::*;

const PHRASE: &str = "habit hope tip crystal because grunt nation idea electric witness alert like";
const CLASS: &str = "0xa60c75061c9650d7f15e11e1bb687917da5bddf23a36eeddee24b2611d6754";

fn felt(text: &str) -> Felt {
    Felt::from_hex(text).unwrap()
}

fn slh_key() -> Vec<Felt> {
    vec![felt("0x11"), felt("0x22")]
}

#[test]
fn ids_are_the_contracts() {
    for scheme in PqScheme::ALL {
        assert_eq!(PqScheme::from_id(u64::from(scheme.id())), Some(scheme));
    }
    for mode in [PqMode::Hybrid, PqMode::PqOnly] {
        assert_eq!(PqMode::from_id(u64::from(mode.id())), Some(mode));
    }
    for id in [0, 3, u64::MAX] {
        assert_eq!(PqScheme::from_id(id), None);
        assert_eq!(PqMode::from_id(id), None);
    }
}

#[test]
fn constructor_calldata_carries_the_stark_key_only_when_hybrid() {
    let stark = felt("0xabc");
    let hybrid =
        constructor_calldata(&stark, PqScheme::SlhDsa, PqMode::Hybrid, &slh_key()).unwrap();
    let expected: Vec<Felt> = ["0xabc", "0x1", "0x1", "0x2", "0x11", "0x22"]
        .map(felt)
        .to_vec();
    assert_eq!(hybrid, expected);
    let pq_only =
        constructor_calldata(&stark, PqScheme::SlhDsa, PqMode::PqOnly, &slh_key()).unwrap();
    assert_eq!(pq_only[0], Felt::ZERO);
    assert_eq!(pq_only[2], Felt::TWO);
}

#[test]
fn refuses_a_key_of_the_wrong_shape_and_a_keyless_hybrid() {
    let stark = felt("0xabc");
    assert!(constructor_calldata(&stark, PqScheme::Falcon, PqMode::Hybrid, &slh_key()).is_err());
    assert!(constructor_calldata(&stark, PqScheme::SlhDsa, PqMode::Hybrid, &[]).is_err());
    assert!(
        constructor_calldata(&Felt::ZERO, PqScheme::SlhDsa, PqMode::Hybrid, &slh_key()).is_err()
    );
    let class = felt(CLASS);
    let zero = account_address(
        &Felt::ZERO,
        PqScheme::SlhDsa,
        PqMode::PqOnly,
        &slh_key(),
        &class,
    );
    assert!(zero.is_err(), "the salt is the Stark key in both modes");
    let classless = account_address(
        &stark,
        PqScheme::SlhDsa,
        PqMode::Hybrid,
        &slh_key(),
        &Felt::ZERO,
    );
    assert!(classless.is_err());
}

#[test]
fn the_address_is_salted_with_the_stark_key_in_both_modes() {
    let stark = felt("0xabc");
    let class = felt(CLASS);
    for mode in [PqMode::Hybrid, PqMode::PqOnly] {
        let calldata = constructor_calldata(&stark, PqScheme::SlhDsa, mode, &slh_key()).unwrap();
        let expected = calculate_contract_address(&stark, &class, &calldata, &Felt::ZERO).unwrap();
        let address = account_address(&stark, PqScheme::SlhDsa, mode, &slh_key(), &class).unwrap();
        assert_eq!(address, expected);
    }
}

#[test]
fn the_phrase_derives_one_key_per_scheme_and_index() {
    let slh = pq_public_key(PHRASE, None, PqScheme::SlhDsa, 0).unwrap();
    assert_eq!(slh.len(), PqScheme::SlhDsa.public_key_felts());
    assert_eq!(
        slh,
        pq_public_key(PHRASE, None, PqScheme::SlhDsa, 0).unwrap()
    );
    assert_ne!(
        slh,
        pq_public_key(PHRASE, None, PqScheme::SlhDsa, 1).unwrap()
    );
    let stark = felt("0xabc");
    let class = felt(CLASS);
    let address = account_address(&stark, PqScheme::SlhDsa, PqMode::Hybrid, &slh, &class);
    assert!(address.is_ok());
    assert!(pq_public_key("not a phrase", None, PqScheme::SlhDsa, 0).is_err());
    assert!(pq_public_key(PHRASE, None, PqScheme::SlhDsa, 1 << 31).is_err());
}

// ponytail: Falcon fails closed until Krusty ships `pq-falcon-keys`; then turn it on in
// Cargo.toml and assert a 29-felt key here.
#[test]
fn falcon_keys_fail_closed_without_krustys_feature() {
    assert!(pq_public_key(PHRASE, None, PqScheme::Falcon, 0).is_err());
}

#[test]
fn signature_shapes_and_floors_are_the_extensions() {
    // `PQ_SCHEME_SHAPES` and `pqAccountSignatureLength`.
    assert_eq!(PqScheme::SlhDsa.signature_felts(), 491);
    assert_eq!(PqScheme::Falcon.signature_felts(), 60);
    // `PQ_VALIDATION_L2_GAS`, `LEGACY_SEPOLIA_FALCON_VALIDATION_L2_GAS`.
    assert_eq!(PqScheme::SlhDsa.validation_l2_gas(false), 36_000_000);
    assert_eq!(PqScheme::SlhDsa.validation_l2_gas(true), 36_000_000);
    assert_eq!(PqScheme::Falcon.validation_l2_gas(false), 34_000_000);
    assert_eq!(PqScheme::Falcon.validation_l2_gas(true), 54_000_000);
}

#[test]
fn account_signature_has_the_four_layouts() {
    let (r, s) = (felt("0xa"), felt("0xb"));
    for scheme in PqScheme::ALL {
        let pq = vec![felt("0x7"); scheme.signature_felts()];
        let hybrid = account_signature(scheme, PqMode::Hybrid, Some((r, s)), &pq).unwrap();
        assert_eq!(hybrid.len(), 4 + scheme.signature_felts());
        assert_eq!(&hybrid[..4], &[Felt::ONE, Felt::from(scheme.id()), r, s]);
        let pq_only = account_signature(scheme, PqMode::PqOnly, None, &pq).unwrap();
        assert_eq!(pq_only.len(), 2 + scheme.signature_felts());
        assert_eq!(&pq_only[2..], pq.as_slice());
        // Refused: a missing or extra Stark pair, and a short post-quantum part.
        assert!(account_signature(scheme, PqMode::Hybrid, None, &pq).is_err());
        assert!(account_signature(scheme, PqMode::PqOnly, Some((r, s)), &pq).is_err());
        assert!(account_signature(scheme, PqMode::Hybrid, Some((r, s)), &pq[1..]).is_err());
    }
}

#[test]
fn krusty_signs_what_the_phrase_key_verifies() {
    let hash = felt("0x5a1e");
    let key = pq_public_key(PHRASE, None, PqScheme::SlhDsa, 0).unwrap();
    let signature = sign_pq_hash(PHRASE, PqScheme::SlhDsa, 0, &hash).unwrap();
    assert_eq!(signature.len(), 491);
    assert!(signature_is_valid(
        PqScheme::SlhDsa,
        &key,
        &hash,
        &signature
    ));
    // Another hash, another index's key, or the other scheme never verifies.
    assert!(!signature_is_valid(
        PqScheme::SlhDsa,
        &key,
        &felt("0x5a1f"),
        &signature
    ));
    let other = pq_public_key(PHRASE, None, PqScheme::SlhDsa, 1).unwrap();
    assert!(!signature_is_valid(
        PqScheme::SlhDsa,
        &other,
        &hash,
        &signature
    ));
    assert!(!signature_is_valid(
        PqScheme::Falcon,
        &key,
        &hash,
        &signature
    ));
}

#[test]
fn falcon_signing_fails_closed_without_krustys_feature() {
    assert!(sign_pq_hash(PHRASE, PqScheme::Falcon, 0, &felt("0x1")).is_err());
}
