//! Read-only status adapter for hacash/fullnode 1.4.1.
//! Never synthesizes transaction capabilities or substitutes a chain ID for a block hash.
use crate::error::{WalletError, WalletResult};
use crate::http_client::shared_http_client;
use serde::Deserialize;
use std::time::Duration;

#[derive(Debug, Deserialize)]
pub struct OfficialNodeStatus {
    pub chain_id: u32,
    pub height: u64,
    pub peers: u64,
    #[serde(skip)]
    pub block_one_hash: Option<String>,
    #[serde(skip)]
    pub tip_timestamp_unix: Option<u64>,
}

#[derive(Deserialize)]
struct Block {
    ret: i64,
    height: u64,
    hash: String,
    timestamp: u64,
}

async fn get<T: serde::de::DeserializeOwned>(url: String) -> WalletResult<T> {
    let mut res = shared_http_client()
        .map_err(WalletError::Node)?
        .get(url)
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .map_err(|e| WalletError::Node(e.to_string()))?;
    if !res.status().is_success() {
        return Err(WalletError::Node(format!(
            "Full node HTTP {}",
            res.status()
        )));
    }
    let mut body = Vec::new();
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|e| WalletError::Node(e.to_string()))?
    {
        if body.len() + chunk.len() > 64 * 1024 {
            return Err(WalletError::Node(
                "Full node status response exceeds 64 KiB".into(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body)
        .map_err(|e| WalletError::Node(format!("Invalid full node status: {e}")))
}

async fn block(base: &str, height: u64) -> WalletResult<Block> {
    let b: Block = get(format!("{base}/query/block/intro?height={height}")).await?;
    if b.ret != 0
        || b.height != height
        || b.hash.len() != 64
        || !b.hash.bytes().all(|c| c.is_ascii_hexdigit())
        || b.timestamp == 0
    {
        return Err(WalletError::Node(format!(
            "Invalid block header at {height}"
        )));
    }
    Ok(b)
}

pub async fn read_official_status(base_url: &str) -> WalletResult<OfficialNodeStatus> {
    let base = base_url.trim_end_matches('/');
    let mut status: OfficialNodeStatus = get(format!("{base}/status")).await?;
    if status.height > 0 {
        let first = block(base, 1).await?;
        status.block_one_hash = Some(first.hash);
        status.tip_timestamp_unix = Some(if status.height == 1 {
            first.timestamp
        } else {
            block(base, status.height).await?.timestamp
        });
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, extract::Query, routing::get};
    use serde_json::json;
    use std::collections::HashMap;

    async fn serve(height: u64, wrong_header: bool) -> String {
        let app = Router::new()
            .route(
                "/status",
                get(move || async move {
                    Json(json!({
                        "chain_id": 0, "height":height, "peers":3, "block_one_hash":"untrusted"
                    }))
                }),
            )
            .route(
                "/query/block/intro",
                get(move |Query(q): Query<HashMap<String, u64>>| async move {
                    let h = q["height"];
                    Json(
                        json!({"height":h + u64::from(wrong_header),"hash":format!("{h:064x}"),
                      "timestamp":1_700_000_000 + h,"ret":0}),
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }
    #[tokio::test]
    async fn status_binds_tip_and_first_header_independently() {
        let s = read_official_status(&serve(91, false).await).await.unwrap();
        assert_eq!(s.block_one_hash, Some(format!("{:064x}", 1)));
        assert_eq!(s.tip_timestamp_unix, Some(1_700_000_091));
        assert!(read_official_status(&serve(3, true).await).await.is_err());
        let empty = read_official_status(&serve(0, false).await).await.unwrap();
        assert!(empty.block_one_hash.is_none() && empty.tip_timestamp_unix.is_none());
    }
}
