//! Transport correlation and the dapp's reviewed action text.

use super::{
    config, felt, judge, privacy, proof_relay, public_rpc, FeeAnswer, Felt, InvokeRequest,
    InvokeStep, PrivacyReply, ReviewedAction, Strk20ProofPurpose,
};

#[derive(uniffi::Record)]
pub struct Strk20RelayRequest {
    pub id: u64,
    pub url: String,
    pub body: Vec<u8>,
    pub deadline_ms: u64,
    pub max_response_bytes: u64,
}

pub(super) struct Request {
    pub id: u64,
    pub deadline: u64,
}

impl Request {
    pub(super) fn relay(&self, url: &str, body: &[u8]) -> Strk20RelayRequest {
        Strk20RelayRequest {
            id: self.id,
            url: url.to_owned(),
            body: body.to_vec(),
            deadline_ms: self.deadline,
            max_response_bytes: proof_relay::MAX_REPLY_BYTES as u64,
        }
    }
}

pub(super) fn rpc_step(request: &Request, body: String, purpose: Strk20ProofPurpose) -> InvokeStep {
    InvokeStep::Proof(public_rpc(request.id, body, purpose, request.deadline))
}

pub(super) fn rpc_reply<'a>(
    reply: &'a PrivacyReply,
    request: &Request,
    now: u64,
) -> Option<&'a str> {
    match reply {
        PrivacyReply::Rpc { id, body, .. } if *id == request.id && now < request.deadline => {
            Some(body)
        }
        _ => None,
    }
}

pub(super) fn http_reply<'a>(
    reply: &'a PrivacyReply,
    request: &Request,
    now: u64,
) -> Option<(u16, &'a [u8])> {
    match reply {
        PrivacyReply::Http {
            id, status, body, ..
        } if *id == request.id && now < request.deadline => Some((*status, body)),
        _ => None,
    }
}

pub(super) fn pool_fee(reply: &PrivacyReply, request: &Request, now: u64) -> Option<u128> {
    let body = rpc_reply(reply, request, now)?;
    match privacy::judge_pool_fee(body, request.id, config::routing().limits.max_pool_fee) {
        FeeAnswer::Fee(fee) if fee > 0 => Some(fee),
        _ => None,
    }
}

pub(super) fn read_felt(reply: &PrivacyReply, request: &Request, now: u64) -> Option<Felt> {
    let body = rpc_reply(reply, request, now)?;
    match judge::single_felt(judge::answer(body, request.id)) {
        judge::CallAnswer::Value(value) => value,
        _ => None,
    }
}

pub(super) fn set_time(reply: &mut PrivacyReply, time: u64) {
    match reply {
        PrivacyReply::Start { now_ms }
        | PrivacyReply::Http { now_ms, .. }
        | PrivacyReply::Rpc { now_ms, .. }
        | PrivacyReply::TransportFailure { now_ms, .. }
        | PrivacyReply::WaitElapsed { now_ms } => *now_ms = time,
    }
}

pub(crate) fn summaries(request: &InvokeRequest) -> Vec<String> {
    use wallet_core::js::felt::address_text;
    use wallet_core::privacy::proof::{CollectPolicy, InvokeArg};

    let address = |value: &Felt| address_text(&felt::canonical(value));
    request.actions.iter().filter_map(|action| Some(match action {
        ReviewedAction::Invoke { contract, calldata } => {
            let data = calldata.iter().map(|item| match item {
                InvokeArg::Felt(value) => felt::canonical(value),
                InvokeArg::PoolAddress => "${poolAddress}".into(),
                InvokeArg::OpenNoteId(index) => format!("${{openNoteIds[{index}]}}"),
            }).collect::<Vec<_>>().join(", ");
            format!("Pool call to {} with calldata [{data}]", address(contract))
        }
        ReviewedAction::ShadowInvoke { calls, collect, .. } => {
            let (label, nonce) = request.shadow.as_ref()?;
            let collect = match collect {
                CollectPolicy::All => "all".into(),
                CollectPolicy::Diff => "balance increase".into(),
                CollectPolicy::Exact(amount) => format!("exactly {amount} base units"),
            };
            let calls = calls.iter().map(|call| {
                let calldata = call.calldata.iter().map(felt::canonical).collect::<Vec<_>>().join(", ");
                format!("{}.{}([{calldata}])", address(&call.contract_address), call.entrypoint)
            }).collect::<Vec<_>>().join("; ");
            format!("Shadow account {label}, nonce {nonce:#x}, collect {collect}. Calls: {calls}")
        }
        ReviewedAction::Transfer { token, recipient, amount } =>
            format!("Private transfer of {amount} base units of {} to {}", address(token), address(recipient)),
        ReviewedAction::Withdraw { token, recipient, amount } =>
            format!("Public withdrawal of {amount} base units of {} to {}", address(token), address(recipient)),
        ReviewedAction::OpenTransfer { token, recipient } =>
            format!("Open note for {} to {}", address(token), address(recipient)),
        _ => return None,
    })).collect()
}
