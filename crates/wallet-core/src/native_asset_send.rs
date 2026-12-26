//! On-chain HIP-20/native-asset transfers (action kind 17).
//!
//! Asset serials and amounts stay as exact `u64` decimal strings at the UI
//! boundary so JavaScript cannot silently round values above 2^53.

use serde::{Deserialize, Serialize};

use crate::error::{WalletError, WalletResult};
use crate::hip23::{Hip23SendCheck, is_valid_hacash_address};
use crate::l1_fee::estimate_native_asset_l1_fee;
use crate::node::NodeClient;

pub const HUSD_SERIAL: u64 = 1027;

pub(crate) fn husd_amount(units: u64) -> String {
    let value = format!("{}.{:06}", units / 1_000_000, units % 1_000_000);
    value
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_string()
}

pub(crate) fn validate_husd_metadata(value: &serde_json::Value) -> WalletResult<()> {
    let asset = &value["asset"];
    if value["ret"] == 0
        && asset["metadata"] == true
        && (asset["serial"] == "1027" || asset["serial"] == HUSD_SERIAL)
        && asset["ticket"] == "HUSD"
        && asset["decimal"] == 6
    {
        Ok(())
    } else {
        Err(WalletError::Policy(
            "HUSD metadata unavailable or inconsistent with mainnet asset #1027".into(),
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeAssetSendPreview {
    pub from: String,
    pub to: String,
    pub serial: String,
    pub amount: String,
    pub owned_amount: String,
    pub fee_mei: f64,
    pub fee_wire: String,
    pub hip23: Hip23SendCheck,
    pub summary: String,
}

pub fn parse_positive_u64_decimal(raw: &str, label: &str) -> WalletResult<u64> {
    let value = raw.trim();
    if value.is_empty()
        || value.starts_with('0')
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(WalletError::Other(format!(
            "{label} must be a canonical positive integer"
        )));
    }
    value
        .parse::<u64>()
        .map_err(|_| WalletError::Other(format!("{label} is out of range")))
}

pub async fn preview_native_asset_send(
    node: &NodeClient,
    from: &str,
    to: &str,
    serial_raw: &str,
    amount_raw: &str,
) -> WalletResult<NativeAssetSendPreview> {
    if !is_valid_hacash_address(to) {
        return Err(WalletError::Other(
            "Invalid recipient. Use a Hacash address".into(),
        ));
    }
    if from == to {
        return Err(WalletError::Other(
            "Cannot send a native asset to your own address".into(),
        ));
    }
    let serial = parse_positive_u64_decimal(serial_raw, "Asset serial")?;
    let amount = parse_positive_u64_decimal(amount_raw, "Asset amount")?;

    let balance = node.query_balance_entry(from, true).await?;
    if balance.assets.is_none() {
        return Err(WalletError::Node(
            "This node did not report native asset balances".into(),
        ));
    }
    let owned_amount = balance
        .native_assets()?
        .into_iter()
        .find(|asset| asset.serial == serial)
        .map(|asset| asset.amount)
        .unwrap_or(0);
    if owned_amount < amount {
        return Err(WalletError::Other(format!(
            "Insufficient HIP-20 asset #{serial}: need {amount}, have {owned_amount}"
        )));
    }

    let fee = estimate_native_asset_l1_fee(
        node,
        from,
        to,
        serial,
        amount,
        crate::send_options::L1FeeSpeed::Normal,
    )
    .await?;
    let hac_balance = balance.hacash_mei()?;
    let mut errors = Vec::new();
    if fee.fee_mei > hac_balance {
        errors.push(format!(
            "Insufficient HAC for network fee: need {:.6}, have {:.6}",
            fee.fee_mei, hac_balance
        ));
    }
    if !errors.is_empty() {
        return Err(WalletError::Policy(errors.join("; ")));
    }
    let hip23 = Hip23SendCheck {
        ok: true,
        warnings: vec![
            "HIP-20 transfers are irreversible. Verify the asset serial and recipient.".into(),
        ],
        errors,
    };
    let summary = format!(
        "Transfer {amount} units of HIP-20 asset #{serial} to {}",
        crate::privacy::mask_address(to)
    );

    Ok(NativeAssetSendPreview {
        from: from.to_owned(),
        to: to.to_owned(),
        serial: serial.to_string(),
        amount: amount.to_string(),
        owned_amount: owned_amount.to_string(),
        fee_mei: fee.fee_mei,
        fee_wire: fee.fee_node,
        hip23,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn husd_units_and_identity_are_exact() {
        assert_eq!(husd_amount(1), "0.000001");
        assert_eq!(husd_amount(12_500_000), "12.5");
        assert_eq!(husd_amount(10_000_000), "10");
        assert_eq!(husd_amount(1_000_000_000_000_000_000), "1000000000000");
        let value = serde_json::json!({"ret":0,"asset":{"serial":"1027","metadata":true,"ticket":"HUSD","decimal":6}});
        validate_husd_metadata(&value).unwrap();
        for (k, v) in [
            ("serial", serde_json::json!("1030")),
            ("ticket", serde_json::json!("hUSDT")),
            ("decimal", serde_json::json!(8)),
            ("metadata", serde_json::json!(false)),
        ] {
            let mut other = value.clone();
            other["asset"][k] = v;
            assert!(validate_husd_metadata(&other).is_err());
        }
    }

    #[test]
    fn fee_units_across_node_versions() {
        let mut current: crate::node::FeeAverageResponse = serde_json::from_str(
            r#"{"ret":0,"purity":"6024000000","purity_unit":232,"feasible":"0.0000999984"}"#,
        )
        .unwrap();
        current.normalize_purity().unwrap();
        let mut previous: crate::node::FeeAverageResponse =
            serde_json::from_str(r#"{"ret":0,"purity":6024,"feasible":"0.0000999984"}"#).unwrap();
        previous.normalize_purity().unwrap();
        assert_eq!(current.purity, previous.purity);
        assert_eq!(current.feasible, previous.feasible);
    }

    #[test]
    fn official_141_unsigned_husd_fixture_matches_the_local_signer() {
        crate::protocol_init::ensure_protocol_setup();
        let body = "02006553f10000681990afd226b1cbc6c5f085cfdc2092d0843241f401010001001100d3234881daaf07d4562308104401b003328c3744240360bebc2000000000";
        let check = |serial, amount| {
            crate::tx_binding::verify_native_asset_transfer(
                body,
                "1AVRuFXNFi3rdMrPH4hdqSgFrEBnWisWaS",
                "1:244",
                "1LFPqztfKhamVuzzV5WV6pHfykktGD5pMW",
                serial,
                amount,
            )
        };
        check(HUSD_SERIAL, 12_500_000).unwrap();
        assert!(check(1030, 12_500_000).is_err());
        assert!(check(HUSD_SERIAL, 1250).is_err());
    }

    #[test]
    fn exact_u64_parser_rejects_ambiguous_or_unsafe_values() {
        for value in ["", "0", "01", "-1", "1.0", "1e3"] {
            assert!(
                parse_positive_u64_decimal(value, "amount").is_err(),
                "{value}"
            );
        }
        assert_eq!(parse_positive_u64_decimal(" 1 ", "amount").unwrap(), 1);
        assert_eq!(
            parse_positive_u64_decimal("18446744073709551615", "amount").unwrap(),
            u64::MAX
        );
        assert!(parse_positive_u64_decimal("18446744073709551616", "amount").is_err());
    }
}
