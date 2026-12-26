//! Historical holdings, never prices or a signing secret. The key is available
//! only during a normal unlock. Each file is bound to the account and network.
use super::WalletService;
use crate::{WalletError, WalletResult, paths};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use zeroize::Zeroizing;

const BUCKET: i64 = 600_000;
const MONTH: i64 = 30 * 24 * 60 * 60 * 1000;
const CAP: usize = 1_048_576;
const DOMAIN: &[u8] = b"HPAY/portfolio/v1";

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Sample {
    at_ms: i64,
    hac: f64,
    hacd: usize,
    btc_sat: u64,
}

fn path(main: bool) -> PathBuf {
    paths::wallet_data_root().join(if main {
        "portfolio-mainnet.v1"
    } else {
        "portfolio-testnet.v1"
    })
}

pub(super) fn clear() -> WalletResult<()> {
    for p in [path(true), path(false)] {
        match std::fs::remove_file(p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(WalletError::Other(e.to_string())),
        }
    }
    Ok(())
}

fn invalid() -> WalletError {
    WalletError::Other("Portfolio archive unavailable".into())
}
fn cipher(key: &[u8]) -> WalletResult<Aes256Gcm> {
    let mut subkey = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(None, key)
        .expand(DOMAIN, &mut *subkey)
        .map_err(|_| invalid())?;
    Aes256Gcm::new_from_slice(&*subkey).map_err(|_| invalid())
}
fn encode(rows: &[Sample], key: &[u8], aad: &[u8]) -> WalletResult<Vec<u8>> {
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let data = Zeroizing::new(serde_json::to_vec(rows).map_err(|_| invalid())?);
    let mut out = nonce.to_vec();
    out.extend(
        cipher(key)?
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &data, aad })
            .map_err(|_| invalid())?,
    );
    Ok(out)
}
fn decode(data: &[u8], key: &[u8], aad: &[u8]) -> WalletResult<Vec<Sample>> {
    if !(28..=CAP).contains(&data.len()) {
        return Err(invalid());
    }
    let bytes = Zeroizing::new(
        cipher(key)?
            .decrypt(
                Nonce::from_slice(&data[..12]),
                Payload {
                    msg: &data[12..],
                    aad,
                },
            )
            .map_err(|_| invalid())?,
    );
    serde_json::from_slice(&bytes).map_err(|_| invalid())
}
fn retain_window(samples: &mut Vec<Sample>, now: i64) {
    samples.retain(|p| p.at_ms >= now - MONTH && p.at_ms <= now);
}
impl WalletService {
    fn portfolio_context(&self) -> Option<(&[u8], String, PathBuf)> {
        if !self.settings.privacy.store_tx_history
            || self.settings.privacy.hide_balances
            || !matches!(self.network_mode.as_str(), "mainnet" | "testnet")
        {
            return None;
        }
        let session = self.unlocked.as_ref()?;
        let key = session.quantum_file_key.as_ref()?.as_bytes();
        Some((
            key,
            format!("{}:{}", self.network_mode, session.address),
            path(self.network_mode == "mainnet"),
        ))
    }

    pub fn portfolio_samples(&mut self) -> WalletResult<Vec<Sample>> {
        self.touch_auto_lock();
        let Some((key, id, file)) = self.portfolio_context() else {
            return Ok(vec![]);
        };
        let meta = match file.symlink_metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(_) => return Err(invalid()),
        };
        if !meta.is_file() || meta.len() > CAP as u64 {
            return Err(invalid());
        }
        let mut rows = decode(
            &std::fs::read(file).map_err(|_| invalid())?,
            key,
            id.as_bytes(),
        )?;
        retain_window(&mut rows, chrono::Utc::now().timestamp_millis());
        Ok(rows)
    }

    pub(super) fn record_portfolio(&mut self, summary: &super::AssetSummary) {
        if self.portfolio_context().is_none()
            || !summary.hac_mei.is_finite()
            || summary.hac_mei < 0.0
        {
            return;
        }
        let Some(btc_sat) = summary
            .btc_wallet_satoshi
            .checked_add(summary.btc_channel_satoshi)
        else {
            return;
        };
        let now = chrono::Utc::now().timestamp_millis();
        let Ok(mut rows) = self.portfolio_samples() else {
            return;
        };
        let Some((key, id, file)) = self.portfolio_context() else {
            return;
        };
        if let Some(last) = rows.last()
            && last.at_ms / BUCKET == now / BUCKET
        {
            if last.hac == summary.hac_mei
                && last.hacd == summary.hacd_count
                && last.btc_sat == btc_sat
            {
                return;
            }
            rows.pop();
        }
        rows.push(Sample {
            at_ms: now,
            hac: summary.hac_mei,
            hacd: summary.hacd_count,
            btc_sat,
        });
        if let Ok(bytes) = encode(&rows, key, id.as_bytes()) {
            // A chart write must never block a balance refresh.
            let _ = paths::secure_write(&file, &bytes);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn history_is_authenticated_scoped_and_expires() {
        let now = MONTH * 2;
        let mut r = vec![
            Sample {
                at_ms: now - MONTH - 1,
                hac: 1.0,
                hacd: 2,
                btc_sat: 3,
            },
            Sample {
                at_ms: now,
                hac: 4.0,
                hacd: 5,
                btc_sat: 6,
            },
        ];
        retain_window(&mut r, now);
        assert_eq!(r.len(), 1);
        let mut c = encode(&r, &[8; 32], b"mainnet:a").unwrap();
        assert_eq!(decode(&c, &[8; 32], b"mainnet:a").unwrap()[0].btc_sat, 6);
        assert!(decode(&c, &[8; 32], b"testnet:a").is_err());
        assert!(decode(&c, &[9; 32], b"mainnet:a").is_err());
        c[15] ^= 1;
        assert!(decode(&c, &[8; 32], b"mainnet:a").is_err());
    }
}
