//! Windows opt-in smoke test for an independently built fullnode 1.4.1.
//! Set HPAY_TEST_FULLNODE to the absolute path and HPAY_FULLNODE_SHA256 to
//! its trusted digest, then run with --ignored --nocapture --test-threads=1.
//! All storage is temporary. Only a loopback API and a loopback seed are used.
#![cfg(all(windows, feature = "desktop"))]

use sha2::{Digest, Sha256};
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use wallet_tauri_common::desktop_node::{
    self as node, ApiPortHolder, ChainAnchor, NodeConfigPlan, NodeProcess, NodeProfile, NodeState,
};

struct Managed(NodeProcess);

impl Drop for Managed {
    fn drop(&mut self) {
        // Also reap the child if a check panics.
        let _ = node::stop_managed_node(&self.0, node::GRACEFUL_STOP_BUDGET);
    }
}

#[test]
#[ignore = "requires an explicitly supplied Windows fullnode 1.4.1 and trusted SHA-256"]
fn official_141_loopback_start_status_stop_and_restart() {
    let Some(exe) = std::env::var_os("HPAY_TEST_FULLNODE").filter(|p| !p.is_empty()) else {
        eprintln!(
            "SKIPPED. Set HPAY_TEST_FULLNODE and HPAY_FULLNODE_SHA256 to run the real node test."
        );
        return;
    };
    let exe = PathBuf::from(exe);
    assert!(
        exe.is_absolute() && exe.is_file(),
        "Supply an absolute path to the fullnode executable."
    );
    let trusted = std::env::var("HPAY_FULLNODE_SHA256")
        .expect("Supply the trusted SHA-256 of the test executable");
    let digest = hex::encode(Sha256::digest(fs::read(&exe).unwrap()));
    assert!(
        digest.eq_ignore_ascii_case(&trusted),
        "The supplied executable digest differs. Nothing launched."
    );

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let wallet = root.join("test-wallet");
    let chain = root.join("test chain");
    let wrong = root.join("must-not-be-used");
    let api = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let api_port = api.local_addr().unwrap().port();
    let p2p = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let p2p_port = p2p.local_addr().unwrap().port();
    // SAFETY: this Windows-only integration test has its own test executable
    // and is the sole test in it. Set environment before creating the runtime.
    unsafe {
        std::env::set_var("HACASH_WALLET_DATA", &wallet);
        std::env::set_var("HACASH_WALLET_NODE_DATA", &chain);
        std::env::set_var("HACASH_WALLET_NODE_API_PORT", api_port.to_string());
        std::env::set_var("HACASH_WALLET_NODE_P2P_PORT", p2p_port.to_string());
        std::env::set_var("HACASH_DATA_DIR", &wrong);
    }
    assert!(node::node_state_dir().starts_with(&wallet));
    let Managed(ref process) = Managed(NodeProcess::new());
    node::approve_picked_binary(&exe).expect("approve the digest-verified test node");
    process.set_picked_binary(Some(exe.clone()));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let status = || {
        runtime
            .block_on(node::node_supervisor_status(process))
            .unwrap()
    };
    drop(api);
    drop(p2p);
    let initial = status();
    assert_eq!(initial.state, NodeState::Stopped, "{}", initial.detail);
    assert_eq!(initial.profile, Some(NodeProfile::Official141));
    assert_eq!(initial.binary.database_type, Some(1));
    let plan = NodeConfigPlan {
        data_dir: PathBuf::from(&initial.data_dir),
        api_port,
        p2p_port,
    };
    assert!(plan.data_dir.starts_with(&chain) && plan.data_dir != chain);
    assert_eq!(initial.api_url, format!("http://127.0.0.1:{api_port}"));

    // Use the supervisor's launch entry point with this private INI instead
    // of sync_managed_node's production mainnet peer configuration.
    let config = root.join("offline.ini");
    let dir = plan.data_dir.to_str().unwrap();
    assert!(!dir.contains(['"', '\r', '\n']));
    fs::write(
        &config,
        format!(
            r#"[engine]
data_dir = "{dir}"
fast_sync = false

[p2p]
listen_ip = 127.0.0.1
listen_port = 0
boot_nodes = 127.0.0.1:1
use_stable_nodes = false
find_nodes = false
accept_nodes = false

[server]
enable = true
listen_ip = 127.0.0.1
listen_port = {api_port}
debug_routes = false

[mint]
chain_id = 0
diamond_form = true

[miner]
enable = false

[diamond_miner]
enable = false
"#
        ),
    )
    .unwrap();

    let mut previous_identity = None;
    for run in 1..=2 {
        let lock = node::take_lock_for_tests(&node::node_lock_path()).unwrap();
        node::launch(process, &exe, &[config.as_os_str()], &plan, lock).unwrap();
        let claim = node::read_claim(&node::node_claim_path()).unwrap();
        assert_eq!(claim.api_port, api_port);
        assert_eq!(claim.data_dir, initial.data_dir);
        let started = Instant::now();
        let deadline = started + Duration::from_secs(30);
        let live = loop {
            let report = status();
            if report.state != NodeState::Starting
                && (report.api_port_holder != ApiPortHolder::BoundByUnknown
                    || started.elapsed() > Duration::from_secs(2))
            {
                break report;
            }
            assert!(Instant::now() < deadline, "Timeout. {report:?}");
            std::thread::sleep(Duration::from_millis(100));
        };
        assert_eq!(live.state, NodeState::CatchingUp, "{live:?}");
        let output = node::observed_for_tests(process).expect("held child");
        assert_eq!(
            output.engine_data_dir.as_deref(),
            Some(initial.data_dir.as_str())
        );
        assert_eq!(
            output.api_line,
            Some(format!("[Api Server] listening on {}", initial.api_url))
        );
        assert!(output.api_bind_error.is_none());
        assert!(matches!(
            node::claim_verdict(&node::node_claim_path(), &node::node_lock_path()),
            node::ClaimVerdict::Held { pid, .. } if pid == claim.pid
        ));
        match live.api_port_holder {
            ApiPortHolder::OurChild { pid } => assert_eq!(pid, claim.pid),
            ApiPortHolder::BoundByUnknown => eprintln!(
                "Windows did not expose a TCP owner PID in this sandbox. Verifying the held child, claim, API and port release."
            ),
            other => panic!("Unexpected listener owner {other:?}"),
        }
        assert!(live.ours && live.can_stop && !live.can_start);
        assert_eq!(live.height, Some(0));
        assert_eq!(live.peers_total, Some(0));
        assert_eq!(live.anchor, ChainAnchor::NotYetAvailable);
        assert_eq!(live.fresh, Some(false));
        assert_eq!(live.tip_timestamp_unix, None);
        assert!(!wrong.exists());
        let identity = fs::read(plan.data_dir.join("node.id")).unwrap();
        assert!(!identity.is_empty());
        if let Some(previous) = previous_identity {
            assert_eq!(
                previous, identity,
                "Restart did not reopen the same database"
            );
        }
        previous_identity = Some(identity);
        assert!(node::stop_managed_node(process, node::GRACEFUL_STOP_BUDGET).unwrap());
        assert!(!node::node_claim_path().exists());
        assert!(node::observed_for_tests(process).is_none());
        assert!(node::take_lock_for_tests(&node::node_lock_path()).is_ok());
        let stopped = status();
        assert_eq!(stopped.state, NodeState::Stopped, "{stopped:?}");
        assert!(!stopped.ours && stopped.can_start && !stopped.can_stop);
        eprintln!(
            "Run {run}: local API {api_port}, height 0, peers 0, stopped_hard={}",
            stopped.stopped_hard
        );
        assert!(!stopped.stopped_hard, "The node required a forced stop");
    }
}
