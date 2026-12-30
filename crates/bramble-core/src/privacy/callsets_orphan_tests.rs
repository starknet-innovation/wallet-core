use super::*;
use crate::{PrivacyReply, Strk20ProofError};

#[test]
fn late_proof_after_partial_reimport_leaves_no_file() {
    check_late_proof(false);
}

#[test]
fn late_proof_after_fully_signed_reimport_leaves_no_file() {
    check_late_proof(true);
}

fn check_late_proof(fully_signed: bool) {
    let pair = Pair::new();
    let [sender, recipient] = &pair.wallets;
    let account = &pair.record.id;
    sender
        .create_multisig_strk20_key(account.clone(), pair.read_for(sender))
        .unwrap();
    let key_share = pair.share();
    let session = sender
        .clone()
        .prepare_multisig_strk20_registration(account.clone(), pair.read_for(sender))
        .unwrap();
    let review = hold(&session);
    let id = &review.id;
    let share = |wallet: &Arc<WalletCore>| -> Value {
        let plan = wallet
            .share_multisig_strk20_callset(id.clone(), pair.read_for(wallet), NOW)
            .unwrap();
        serde_json::from_str(&plan.events()[0]).unwrap()
    };
    let sign = |wallet: &Arc<WalletCore>| {
        let signer = wallet
            .account_records(NetworkId::Mainnet)
            .unwrap()
            .remove(0);
        wallet
            .sign_multisig_strk20_callset(id.clone(), signer.id, pair.read_for(wallet))
            .unwrap()
    };
    let card = || {
        sender
            .multisig_strk20_callsets(account.clone(), pair.read_for(sender))
            .unwrap()
    };
    let discard = || {
        sender
            .discard_multisig_strk20_callset(account.clone(), id.clone())
            .unwrap()
    };
    let path = pair.dirs[0].path().join(format!(
        "strk20-callset-proof-{}.json",
        id.rsplit_once(':').unwrap().1
    ));
    assert_eq!(
        pair.sync(1, &[&key_share, &share(sender)], &pair.guids)
            .received,
        2
    );
    assert_eq!(sign(sender).signed, 1);
    assert_eq!(sign(recipient).signed, 1);
    assert_eq!(pair.sync(0, &[&share(recipient)], &pair.guids).received, 1);
    let active = card().remove(0);
    assert_eq!(
        (active.signed, active.threshold, active.prepared_here),
        (2, 2, true)
    );
    let proving = sender
        .clone()
        .resume_multisig_strk20_callset(id.clone(), pair.read_for(sender))
        .unwrap();
    let (post, reply) = registration_proof(&pair, sender, &proving);
    if fully_signed {
        assert_eq!(pair.sync(1, &[&share(sender)], &pair.guids).received, 1);
    }
    assert!(!path.exists());
    discard();
    assert!(card().is_empty());
    assert_eq!(pair.sync(0, &[&share(recipient)], &pair.guids).received, 1);
    let imported = card().remove(0);
    assert_eq!(imported.id, *id);
    assert_eq!(
        (imported.signed, imported.threshold, imported.prepared_here),
        (if fully_signed { 2 } else { 1 }, 2, false)
    );
    assert!(!path.exists());
    let result = proving.advance(PrivacyReply::Http {
        id: post,
        status: 200,
        body: reply,
        now_ms: 0,
    });
    assert!(matches!(result, Err(Strk20ProofError::Refused)));
    assert!(!path.exists());
    discard();
    assert!(card().is_empty());
    assert!(!path.exists());
}
