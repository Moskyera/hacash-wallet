//! Native HPAY operator API for the pinned Hacash mainnet engine.
//! Same registry, consensus, transaction parser, admission checks and relay as DB1.
use base::{ApiExecCtx, ApiRequest, ApiResponse, ApiRoute, ApiService, Scaner};
use serde_json::{Value, json};
use std::sync::Arc;
use sys::ToHex;

const BLOCK_ONE: &str = "001e231cb03f9938d54f04407797b8188f0375eb10f0bcb426dccae87dcadb56";
const MIN_HEIGHT: u64 = 765_432;
const MAX_AGE: u64 = 3600;
const MAX_FUTURE: u64 = 120;

#[derive(Clone)]
struct Operator {
    transactions: Vec<u8>,
    actions: Vec<u16>,
}

fn main() -> sys::Rerr {
    let Some(path) = std::env::args_os().nth(1) else {
        return sys::errf!("Supply the dedicated hpay-db1.ini configuration");
    };
    let config = app::fullnode::config::load(std::path::Path::new(&path))?;
    let registry = Arc::new(app::standard_registry()?);
    let (transactions, actions) = registry.hpay_codecs();
    let api = Operator {
        transactions,
        actions,
    };
    if app::DB_VERSION != 1 || !api.hub_codecs() {
        return sys::errf!("Incompatible DB or channel codecs");
    }
    let consensus = Arc::new(mint::HacashConsensus::with_config(
        registry.as_ref(),
        config.mint,
        config.miner,
    )?);
    println!(
        "HPAY operator node | Hacash {} DB{} | local API, mainnet",
        app::HACASH_NODE_VERSION,
        app::DB_VERSION
    );
    app::fullnode::run_with(Some(Arc::new(api)), registry, consensus)
}

impl Scaner for Operator {
    fn name(&self) -> &str {
        "hpay-db1"
    }
    fn api_services(&self) -> Vec<Arc<dyn ApiService>> {
        vec![Arc::new(self.clone())]
    }
}

impl ApiService for Operator {
    fn name(&self) -> &str {
        "hpay-db1"
    }
    fn routes(&self) -> Vec<ApiRoute> {
        let api = self.clone();
        vec![
            ApiRoute::get("/query/capabilities", move |ctx, req| {
                if !local(&req) {
                    return reject("Loopback only");
                }
                match observe(ctx) {
                    Ok(tip) => ApiResponse::json(api.capabilities(&tip).to_string()),
                    Err(e) => reject(e),
                }
            }),
            ApiRoute::post("/submit/transaction/hpay-bound", submit),
        ]
    }
}

fn local(req: &ApiRequest) -> bool {
    req.peer_ip.is_some_and(|ip| ip.is_loopback())
}

fn reject(message: &str) -> ApiResponse {
    ApiResponse::json(json!({"ret":1,"err":message}).to_string())
}

fn instance_id() -> String {
    fn field(out: &mut Vec<u8>, value: &str) {
        out.extend_from_slice(&(value.len() as u64).to_be_bytes());
        out.extend_from_slice(value.as_bytes());
    }
    let mut bytes = b"HPAY/NETWORK-INSTANCE/V1".to_vec();
    field(&mut bytes, "mainnet");
    bytes.extend_from_slice(&0u32.to_be_bytes());
    bytes.push(1);
    field(&mut bytes, BLOCK_ONE);
    field(&mut bytes, "hacash-mainnet");
    bytes.extend_from_slice(&2u64.to_be_bytes());
    hex::encode(sys::sha2_256(bytes))
}

struct Tip {
    height: u64,
    timestamp: u64,
    now: u64,
    peers: usize,
    inhibited: bool,
    anchored: bool,
}

impl Tip {
    fn fresh(&self) -> bool {
        self.height > 0
            && self.timestamp > 0
            && self.timestamp <= self.now.saturating_add(MAX_FUTURE)
            && self.now.saturating_sub(self.timestamp) <= MAX_AGE
    }
    fn ready(&self) -> bool {
        self.anchored
            && self.height >= MIN_HEIGHT
            && self.fresh()
            && self.peers > 0
            && !self.inhibited
    }
}

fn observe(ctx: &ApiExecCtx) -> Result<Tip, &'static str> {
    let engine = &ctx.engine;
    if engine.consensus().chain_id().get() != 0 || engine.config().fast_sync {
        return Err("Validated mainnet required");
    }
    let snapshot = engine
        .optimistic_canonical()
        .ok()
        .flatten()
        .ok_or("Retry when DB1 is available")?;
    let head = engine.latest_block();
    let height = snapshot.head_height;
    let anchored = if height > 0 {
        let (stored_hash, data) = engine
            .store()
            .block_data_by_height(1)
            .map_err(|_| "Block one read failed")?
            .ok_or("Waiting for block one")?;
        let first = base::BlkPkg::from_bytes(
            engine.services().as_ref(),
            data.to_vec(),
            base::PkgSource::new(base::PkgOrigin::Api),
        )
        .map_err(|_| "Block one decode failed")?;
        if first.height() != 1
            || first.hash() != stored_hash
            || stored_hash.as_ref().to_hex() != BLOCK_ONE
        {
            return Err("Mainnet block one mismatch");
        }
        true
    } else {
        false
    };
    let tip = Tip {
        height,
        anchored,
        timestamp: head.timestamp(),
        now: sys::curtimes(),
        peers: ctx.node.all_peer_prints().len(),
        inhibited: engine.is_packing_inhibited(),
    };
    if head.hash() != snapshot.head_hash || !engine.validate_optimistic(snapshot.epoch) {
        return Err("Chain head changed, retry");
    }
    Ok(tip)
}

fn check_request(req: &ApiRequest) -> Result<(), &'static str> {
    if !local(req) {
        return Err("Loopback only");
    }
    if req.query("chain_id") != Some("0") {
        return Err("HPAY chain_id mismatch");
    }
    if req.query("network_instance_id") != Some(instance_id().as_str()) {
        return Err("HPAY network_instance_id mismatch");
    }
    if req.query("hexbody") != Some("true") || req.query.len() != 3 {
        return Err("Expected hexbody=true and only the mainnet binding");
    }
    Ok(())
}

fn submit(ctx: &ApiExecCtx, req: ApiRequest) -> ApiResponse {
    if let Err(e) = check_request(&req) {
        return reject(e);
    }
    // Called after decoding and native size / fee checks, immediately before
    // submit_transaction. The expected ID is pinned to exactly one network.
    mint::api::submit_checked(ctx, req, |ctx| {
        if observe(ctx)?.ready() {
            Ok(())
        } else {
            Err("HPAY mainnet not ready")
        }
    })
}

impl Operator {
    fn hub_codecs(&self) -> bool {
        self.transactions.contains(&2)
            && [1, 2, 3, 14, 0x0411]
                .iter()
                .all(|n| self.actions.contains(n))
    }
    fn capabilities(&self, tip: &Tip) -> Value {
        let params = &hacash_params::MAINNET_PARAMS;
        let p = &params.protocol;
        let gas = p.tx_gas_budget_cap_byte;
        let next = tip.height.saturating_add(1);
        let active = next >= MIN_HEIGHT;
        let txs: Vec<_> = self
            .transactions
            .iter()
            .copied()
            .filter(|n| {
                *n == 2
                    || (*n == 3 && active)
                    || (*n == 1 && next <= p.type1_deprecated_after_height)
            })
            .collect();
        let enabled: Vec<_> = self
            .actions
            .iter()
            .copied()
            .filter(|n| active || matches!(n, 1..=8 | 13 | 14 | 32 | 33))
            .collect();
        let has = |ids: &[u16]| ids.iter().all(|id| self.actions.contains(id));
        let hvm = has(&[40, 41, 44]);
        json!({
            "ret":0, "api_version":1,
            "node":{"name":"hpay-db1-node","version":app::HACASH_NODE_VERSION,
                "build_time":app::HACASH_NODE_BUILD_TIME,"database_version":app::DB_VERSION},
            "chain":{"id":0,"mainnet":true,"height":tip.height,"next_height":next},
            "network":{"kind":"mainnet","node_profile_id":"hacash-mainnet",
                "block_1_available":tip.anchored,"block_1_hash":tip.anchored.then_some(BLOCK_ONE),
                "instance_id":tip.anchored.then(instance_id),"transaction_format_version":2,
                "current_height":tip.height,"funding_confirmed":false,"transaction_ready":tip.ready() && self.hub_codecs()},
            "sync":{"tip_timestamp_unix":tip.timestamp,"observed_unix":tip.now,
                "tip_age_seconds":tip.now.saturating_sub(tip.timestamp),"max_tip_age_seconds":MAX_AGE,
                "fresh":tip.fresh(),"inhibited":tip.inhibited},
            "peers":{"measured":true,"total":tip.peers},
            "istanbul":{"activation_height":MIN_HEIGHT,"evaluation_height":next,"active":active},
            "transactions":{"registered":self.transactions,"enabled":txs},
            "actions":{"registered":self.actions,"enabled":enabled},
            "features":{"channel_unilateral_exit":false,"channel_registry_unilateral_exit":false,
                "action_guard":has(&[0x0411,0x0412,0x0413,0x0414]),"tx_blob":has(&[0x0402]),
                "ast":has(&[25,26]),"tex":has(&[22]),"native_assets":has(&[17,18,19]),
                "hip20_primitives":has(&[16,17,18,19]),"hip20":false,"hvm":hvm,"p2sh":hvm && has(&[46]),
                "account_abstraction":hvm && has(&[46]),"intent":hvm,"contract_state_leasing":hvm,
                "ir_decompilation":false,"req_sign_list":has(&[0x0414]),"type4_mainnet":false,
                "exact_unsigned_simulation":false},
            "api":{"transaction_submit_bound":true,"transaction_submit":true,"transaction_query":true,
                "balance_query":true,"reconciliation_by_tx_hash":true,"hpay_channel_registry_query":false},
            "limits":{"max_tx_size":params.mint.max_tx_size,"max_tx_actions":p.tx_actions_max,
                "max_type3_signers":p.max_type3_signers,"gas_max_byte":gas,
                "gas_max":p.decode_gas_budget(gas),"ast_depth":p.ast_tree_depth_max}
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accept_bound_mainnet_requests() {
        let mut req = ApiRequest {
            peer_ip: Some("127.0.0.1".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(
            instance_id(),
            "5a310ec0f487a37156a182c67778495f66e5c7502f9871829edc790023b123cf"
        );
        for (k, v) in [
            ("hexbody", "true"),
            ("chain_id", "0"),
            ("network_instance_id", &instance_id()),
        ] {
            assert!(check_request(&req).is_err());
            req.query.insert(k.into(), v.into());
        }
        assert!(check_request(&req).is_ok());
        for (k, v) in [
            ("chain_id", "00"),
            ("chain_id", "1"),
            ("hexbody", "false"),
            ("network_instance_id", &"f".repeat(64)),
            ("only_insert_txpool", "true"),
        ] {
            let mut bad = req.clone();
            bad.query.insert(k.into(), v.into());
            assert!(check_request(&bad).is_err());
        }
        req.peer_ip = Some("192.0.2.1".parse().unwrap());
        assert!(check_request(&req).is_err());
    }

    #[test]
    fn readiness_requires_live_canonical_state() {
        let (transactions, actions) = app::standard_registry().unwrap().hpay_codecs();
        let api = Operator {
            transactions,
            actions,
        };
        let mut tip = Tip {
            height: MIN_HEIGHT,
            timestamp: 9000,
            now: 10000,
            peers: 1,
            inhibited: false,
            anchored: true,
        };
        let ready = |t: &Tip| api.capabilities(t)["network"]["transaction_ready"] == true;
        assert!(ready(&tip));
        assert_eq!(
            api.capabilities(&tip)["features"]["channel_registry_unilateral_exit"],
            false
        );
        tip.peers = 0;
        assert!(!ready(&tip));
        tip.peers = 1;
        tip.inhibited = true;
        assert!(!ready(&tip));
        tip.inhibited = false;
        tip.anchored = false;
        assert!(!ready(&tip));
        tip.anchored = true;
        tip.timestamp = 6399;
        assert!(!ready(&tip));
        tip.timestamp = 10121;
        assert!(!ready(&tip));
        tip.timestamp = 10000;
        tip.height = MIN_HEIGHT - 1;
        assert!(!ready(&tip));
    }
}
