//! Read-only pages from the selected node. No account is sent to a third-party
//! indexer. A page is bound to the predecessor hash of the previous page.
use super::{NodeClient, WalletError, WalletResult, WalletService};
use crate::{
    node::http_get_json,
    privacy::{mask_address, mask_hash},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Cursor {
    pub height: u64,
    pub position: usize,
    pub anchor: Option<String>,
}
#[derive(Serialize, Debug)]
pub struct Entry {
    height: u64,
    time: u64,
    tx: String,
    flow: &'static str,
    peer: String,
    quantity: String,
    asset: String,
}
#[derive(Serialize)]
pub struct Page {
    upper: u64,
    lower: u64,
    next: Option<Cursor>,
    transfers: Vec<Entry>,
}
pub struct Reader {
    address: String,
    network: String,
    url: String,
    node: NodeClient,
}

fn invalid() -> WalletError {
    WalletError::Node("Incomplete transfer scan or chain changed. Refresh from the tip.".into())
}
fn hash(v: &Value) -> WalletResult<&str> {
    v.as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        .ok_or_else(invalid)
}
fn natural(v: &Value) -> WalletResult<u64> {
    v.as_u64()
        .or_else(|| v.as_str()?.parse().ok())
        .ok_or_else(invalid)
}
fn amount(v: &Value) -> WalletResult<String> {
    let s = if let Some(s) = v.as_str() {
        s.to_owned()
    } else {
        v.to_string()
    };
    let valid = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    if s.len() > 80
        || !s
            .split_once('.')
            .map_or_else(|| valid(&s), |(a, b)| valid(a) && valid(b))
    {
        return Err(invalid());
    }
    Ok(s)
}
fn parse_value(t: &Value, main: bool) -> WalletResult<(String, String)> {
    if let Some(asset) = t.get("asset") {
        let serial = natural(&asset["serial"])?;
        let units = natural(&asset["amount"])?;
        if main && serial == crate::native_asset_send::HUSD_SERIAL {
            let text = format!("{}.{:06}", units / 1_000_000, units % 1_000_000);
            return Ok((
                "HUSD #1027".into(),
                text.trim_end_matches('0').trim_end_matches('.').into(),
            ));
        }
        return Ok((format!("HIP-20 #{serial} · atomic"), units.to_string()));
    }
    if let Some(sat) = t.get("satoshi") {
        let units = natural(sat)?;
        return Ok((
            "BTC".into(),
            format!("{}.{:08}", units / 100_000_000, units % 100_000_000),
        ));
    }
    if let Some(d) = t.get("diamond") {
        let count = natural(d).or_else(|_| {
            if d.as_str().is_some_and(|s| s.len() == 6) {
                Ok(1)
            } else {
                Err(invalid())
            }
        })?;
        return Ok(("HACD".into(), count.to_string()));
    }
    if t["diamonds"].is_string() {
        let names = t["diamonds"].as_str().ok_or_else(invalid)?.replace(',', "");
        if !names.is_empty() && names.len().is_multiple_of(6) {
            return Ok(("HACD".into(), (names.len() / 6).to_string()));
        }
    }
    Ok((
        "HAC".into(),
        amount(t.get("hacash").unwrap_or(&t["amount"]))?,
    ))
}

impl Reader {
    fn entry(
        &self,
        action: &Value,
        height: u64,
        time: u64,
        tx: &str,
    ) -> WalletResult<Option<Entry>> {
        let from = action["from"].as_str().ok_or_else(invalid)?;
        let to = action["to"].as_str().ok_or_else(invalid)?;
        let (flow, peer) = match (from == self.address, to == self.address) {
            (true, true) => ("self", to),
            (true, false) => ("sent", to),
            (false, true) => ("received", from),
            _ => return Ok(None),
        };
        if !crate::hip23::is_valid_hacash_address(peer) {
            return Err(invalid());
        }
        let (asset, quantity) = parse_value(action, self.network == "mainnet")?;
        Ok(Some(Entry {
            height,
            time,
            tx: tx.into(),
            flow,
            peer: peer.into(),
            quantity,
            asset,
        }))
    }

    pub async fn page(&self, cursor: Option<Cursor>) -> WalletResult<Page> {
        if self.network == "mainnet"
            && !self
                .node
                .block_intro(1)
                .await?
                .hash
                .eq_ignore_ascii_case(crate::node_discovery::MAINNET_BLOCK_ONE_HASH)
        {
            return Err(invalid());
        }
        let mut cur = match cursor {
            Some(c) => c,
            None => {
                let tip = self.node.ping().await?;
                Cursor {
                    height: natural(&tip["latest"]["height"])?,
                    position: 0,
                    anchor: None,
                }
            }
        };
        let upper = cur.height;
        if upper == 0 || upper > u32::MAX as u64 {
            return Err(invalid());
        }
        let mut transfers = Vec::new();
        let mut left = 48;
        loop {
            let height = cur.height;
            let block: Value = http_get_json(format!(
                "{}/query/block/intro?height={height}&tx_hash_list=true&unit=mei",
                self.url
            ))
            .await?;
            let bh = hash(&block["hash"])?;
            let list = block["tx_hash_list"].as_array().ok_or_else(invalid)?;
            if block["ret"] != 0
                || block["height"] != height
                || block["transaction"] != list.len()
                || cur.position > list.len()
                || cur.anchor.as_deref().is_some_and(|s| s != bh)
            {
                return Err(invalid());
            }
            let time = natural(&block["timestamp"])?;
            for (i, item) in list.iter().enumerate().skip(cur.position) {
                if left == 0 || transfers.len() >= 500 {
                    return Ok(Page {
                        upper,
                        lower: height,
                        next: Some(Cursor {
                            height,
                            position: i,
                            anchor: Some(bh.into()),
                        }),
                        transfers,
                    });
                }
                left -= 1;
                let tx = hash(item)?;
                let body: Value = http_get_json(format!(
                    "{}/query/coin/transfer?height={height}&txposi={i}&unit=mei&coinkind=hsda",
                    self.url
                ))
                .await?;
                if body["ret"] != 0
                    || body["block_hash"] != bh
                    || body["tx_hash"] != tx
                    || body["block_timestamp"] != time
                {
                    return Err(invalid());
                }
                let actions = body["transfers"].as_array().ok_or_else(invalid)?;
                for action in actions {
                    if let Some(e) = self.entry(action, height, time, tx)? {
                        transfers.push(e);
                    }
                }
            }
            if height == 1 {
                return Ok(Page {
                    upper,
                    lower: 1,
                    next: None,
                    transfers,
                });
            }
            cur = Cursor {
                height: height - 1,
                position: 0,
                anchor: Some(hash(&block["prevhash"])?.into()),
            };
            if upper - height >= 19 || left == 0 || transfers.len() >= 500 {
                return Ok(Page {
                    upper,
                    lower: height,
                    next: Some(cur),
                    transfers,
                });
            }
        }
    }
}

impl WalletService {
    pub fn transfer_reader(&mut self) -> WalletResult<Reader> {
        self.touch_auto_lock();
        let address = self.require_address()?;
        if self.settings.hardware_signing_mode == "airgap_only" || self.cold_vault_configured()? {
            return Err(WalletError::Policy("Offline vault".into()));
        }
        Ok(Reader {
            address,
            network: self.network_mode.clone(),
            url: self.node.base_url().into(),
            node: self.node.clone(),
        })
    }
    pub fn finish_transfer_page(&mut self, reader: Reader, mut page: Page) -> WalletResult<Page> {
        let current = self.transfer_reader()?;
        if current.address != reader.address
            || current.network != reader.network
            || current.url != reader.url
        {
            return Err(invalid());
        }
        for entry in &mut page.transfers {
            if self.settings.privacy.hide_addresses {
                entry.tx = mask_hash(&entry.tx);
                entry.peer = mask_address(&entry.peer);
            }
            if self.settings.privacy.hide_balances {
                entry.quantity = "••••".into();
            }
        }
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn exact_chain_units_and_network_identity() {
        let v = json!({"asset":{"serial":1027,"amount":9007199254740993_u64}});
        assert_eq!(
            parse_value(&v, true).unwrap(),
            ("HUSD #1027".into(), "9007199254.740993".into())
        );
        assert_ne!(parse_value(&v, false).unwrap().0, "HUSD #1027");
        assert_eq!(
            parse_value(&json!({"satoshi":1}), true).unwrap().1,
            "0.00000001"
        );
        assert_eq!(parse_value(&json!({"diamond":3}), true).unwrap().1, "3");
        assert_eq!(
            parse_value(&json!({"hacash":"0.12345678"}), true)
                .unwrap()
                .1,
            "0.12345678"
        );
        assert!(parse_value(&json!({"hacash":"12 HAC"}), true).is_err());
    }
    #[test]
    fn matches_both_directions_and_ignores_unrelated_actions() {
        let a = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
        let b = "1BitcoinEaterAddressDontSendf59kuE";
        let r = Reader {
            address: a.into(),
            network: "mainnet".into(),
            url: "http://127.0.0.1:8080".into(),
            node: NodeClient::new("http://127.0.0.1:8080").unwrap(),
        };
        let flow = |from: &str, to: &str| {
            r.entry(&json!({"from":from,"to":to,"hacash":"1"}), 1, 1, "tx")
                .unwrap()
                .map(|e| e.flow)
        };
        assert_eq!(flow(a, b), Some("sent"));
        assert_eq!(flow(b, a), Some("received"));
        assert_eq!(flow(a, a), Some("self"));
        assert_eq!(flow(b, b), None);
    }
}
