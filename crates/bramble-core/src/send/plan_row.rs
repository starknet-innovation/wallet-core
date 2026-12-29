//! What a plan's pending record names in its activity row.

use wallet_core::send::plan::PendingKind;

use super::ActivityKind;
use crate::felt;

type Text = Option<String>;

/// What a pending record's row names: its kind, amount, counterparty, token symbol, token
/// address, and whether it moves value out. Only a public send does (`transfer-ops.ts`); a
/// batch's row names a token without a direction, as the extension's swap and staking rows do,
/// and a payee only when its builder named one (an NFT send's, `nft-transfer-submit.ts`).
pub(super) fn row(kind: PendingKind) -> (ActivityKind, Text, Text, Text, Text, bool) {
    match kind {
        PendingKind::Transfer {
            amount,
            recipient,
            symbol,
            token_address,
        } => (
            ActivityKind::Transfer,
            Some(amount),
            Some(felt::canonical(&recipient)),
            Some(symbol),
            Some(felt::canonical(&token_address)),
            true,
        ),
        PendingKind::Invoke {
            asset,
            counterparty,
        } => {
            let counterparty = counterparty.map(|payee| felt::canonical(&payee));
            match asset {
                Some(asset) => (
                    ActivityKind::Invoke,
                    asset.amount,
                    counterparty,
                    Some(asset.symbol),
                    Some(felt::canonical(&asset.token_address)),
                    false,
                ),
                None => (ActivityKind::Invoke, None, counterparty, None, None, false),
            }
        }
        PendingKind::Deployment => (ActivityKind::Deploy, None, None, None, None, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wallet_core::send::plan::ActivityAsset;
    use wallet_core::Felt;

    #[test]
    fn a_batchs_row_names_its_token_without_a_direction_and_a_send_moves_value_out() {
        let token = Felt::from(0x51u8);
        let swap = PendingKind::Invoke {
            asset: Some(ActivityAsset {
                amount: Some("0.01".into()),
                symbol: "ETH".into(),
                token_address: token,
            }),
            counterparty: None,
        };
        let address = Some(felt::canonical(&token));
        assert_eq!(
            row(swap),
            (
                ActivityKind::Invoke,
                Some("0.01".into()),
                None,
                Some("ETH".into()),
                address.clone(),
                false
            )
        );
        let send = PendingKind::Transfer {
            amount: "1.5".into(),
            recipient: Felt::from(0x7u8),
            symbol: "STRK".into(),
            token_address: token,
        };
        let (kind, .., sent_token, outgoing) = row(send);
        assert_eq!(
            (kind, sent_token, outgoing),
            (ActivityKind::Transfer, address, true)
        );
        let bare = PendingKind::Invoke {
            asset: None,
            counterparty: None,
        };
        assert_eq!(
            row(bare),
            (ActivityKind::Invoke, None, None, None, None, false)
        );
        let nft = PendingKind::Invoke {
            asset: None,
            counterparty: Some(Felt::from(0x7u8)),
        };
        assert_eq!(
            row(nft),
            (
                ActivityKind::Invoke,
                None,
                Some("0x7".into()),
                None,
                None,
                false
            )
        );
    }
}
