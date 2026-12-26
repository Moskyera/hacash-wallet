//! The official fullnode uses a different INI, database layout and status API.
//! Keep telemetry separate from NodeCapabilities so a healthy node cannot
//! accidentally promote a wallet feature or authorize a transaction.
use super::*;
use hacash_wallet_core::{HPAY_MAINNET_MIN_SAFE_HEIGHT, official_node::OfficialNodeStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum NodeProfile {
    #[serde(rename = "legacy_1_0")]
    Legacy10,
    #[serde(rename = "official_1_4_1")]
    Official141,
}

impl NodeProfile {
    pub(super) fn from_binary(binary: &NodeBinaryReport) -> Option<Self> {
        match binary.version.as_deref()? {
            "full node v1.4.1" => Some(Self::Official141),
            legacy if legacy.starts_with("full node v1.0.") => Some(Self::Legacy10),
            _ => None,
        }
    }
}

pub(super) fn synchronous_store(binary: Option<&NodeBinaryReport>) -> bool {
    binary.is_some_and(|report| {
        NodeProfile::from_binary(report) == Some(NodeProfile::Official141)
            && report.database_type == Some(1)
    })
}

/// Keep the existing backend-specific directory. The node's block index and
/// state databases are separate, and both must persist before a restart.
/// Change only the child's environment, including when launched at startup.
pub(super) fn configure_storage(command: &mut Command, binary: Option<&NodeBinaryReport>) {
    command.env_remove("HACASH_DATA_DIR");
    if synchronous_store(binary) {
        command.env("HACASH_DB_SYNC", "1");
    }
}

pub(super) fn validate_probe(probe: &NodeBinaryProbe) -> Result<(), String> {
    let legacy = probe
        .version
        .strip_prefix("full node v1.0.")
        .is_some_and(|patch| patch.parse::<u32>().is_ok());
    if legacy && probe.database_type.is_some() && probe.backend.is_none() {
        return Ok(());
    }
    if probe.version == "full node v1.4.1"
        && probe.database_type == Some(1)
        && matches!(
            probe.backend.as_deref(),
            Some("sled" | "rocksdb" | "leveldb-sys" | "rusty-leveldb")
        )
    {
        return Ok(());
    }
    Err(format!(
        "Unsupported node version or storage backend in {}. Choose a Hacash 1.4.1 or 1.0.x full node.",
        probe.line
    ))
}

pub(super) struct Configuration {
    pub plan: NodeConfigPlan,
    pub path: PathBuf,
    pub profile: Option<NodeProfile>,
}

pub(super) fn configuration(binary: &NodeBinaryReport) -> Configuration {
    let profile = NodeProfile::from_binary(binary);
    let mut plan = NodeConfigPlan::standard();
    let mut path = node_config_path();
    if profile == Some(NodeProfile::Official141) {
        // Only reached with the exact backends accepted by validate_probe.
        // Never allow a new backend to open any other backend's files.
        let backend = binary.backend.as_deref().expect("checked 1.4.1 backend");
        let store = format!("mainnet-1.4.1-db1-{backend}");
        plan.data_dir.push(&store);
        path.set_file_name(format!("{store}.ini"));
    }
    Configuration {
        plan,
        path,
        profile,
    }
}

impl Configuration {
    fn render(&self) -> Result<String, String> {
        if self.profile != Some(NodeProfile::Official141) {
            return render_node_config(&self.plan);
        }
        let dir = &self.plan.data_dir;
        if !dir.is_absolute() {
            return Err("The full node requires an absolute chain folder.".into());
        }
        let dir = dir
            .to_str()
            .ok_or("The chain folder must be a Unicode path.")?;
        // 1.4.1 treats '#' and ';' anywhere in an unquoted value as comments.
        if dir.contains(['"', '\r', '\n', '\0']) {
            return Err(
                "The chain folder cannot contain double quotes or control characters.".into(),
            );
        }
        let api = self.plan.api_port;
        let p2p = self.plan.p2p_port;
        let boots = BOOT_NODES.join(",");
        Ok(format!(
            r#"; HPAY managed Hacash mainnet 1.4.1
[engine]
data_dir = "{dir}"
fast_sync = false

[p2p]
listen_ip = 0.0.0.0
listen_port = {p2p}
boot_nodes = {boots}
find_nodes = true
backbone_peers = {BACKBONE_PEERS}
offshoot_peers = 200

[server]
enable = true
listen_ip = 127.0.0.1
listen_port = {api}
debug_routes = false

[mint]
chain_id = 0
diamond_form = true

[miner]
enable = false

[diamond_miner]
enable = false
"#
        ))
    }

    pub(super) fn write(&self) -> Result<ConfigWrite, String> {
        let desired = self.render()?;
        if self.profile == Some(NodeProfile::Official141) {
            // A linked folder would let a different backend open legacy
            // files even though HPAY generated a distinct data_dir.
            let root = &self.plan.data_dir;
            for path in [
                self.path.clone(),
                root.clone(),
                root.join("block"),
                root.join("state_v1"),
                root.join("vmlog"),
                root.join("node.id"),
            ] {
                match fs::symlink_metadata(&path) {
                    Ok(meta) if linked(&meta) => {
                        return Err(format!(
                            "The managed node requires separate storage. {} is a link.",
                            path.display()
                        ));
                    }
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                        return Err(format!("Cannot inspect {}. {e}", path.display()));
                    }
                    _ => {}
                }
            }
        }
        let result = write_rendered_config(&self.path, &desired)?;
        if self.profile == Some(NodeProfile::Official141)
            && matches!(result, ConfigWrite::LeftAlone { .. })
        {
            return Err(self.edited());
        }
        Ok(result)
    }

    fn edited(&self) -> String {
        format!(
            "HPAY preserved the edited file at {}. Move it aside before starting the managed node so HPAY can use an isolated database and a local-only API.",
            self.path.display()
        )
    }

    pub(super) fn inspect(&self) -> Option<ConfigWrite> {
        if self.profile != Some(NodeProfile::Official141) {
            return inspect_node_config(&self.path, &self.plan);
        }
        let existing = fs::read_to_string(&self.path).ok()?;
        match judge_existing_config(&self.path, &existing, &self.render().ok()?) {
            Some(ConfigWrite::LeftAlone { .. }) => Some(ConfigWrite::LeftAlone {
                reason: self.edited(),
            }),
            _ => Some(ConfigWrite::Unchanged),
        }
    }
}

const VERIFY_ERROR: &str = "HPAY cannot verify the automatic full node";
const PICK_ERROR: &str = "The selected full node has changed or has no saved SHA-256 approval. Verify its source and select it again to approve this file.";

// Hold the open handle through process creation. On Windows this denies
// writes and deletes between hashing the candidate and invoking it.
fn read_digest(path: &Path) -> Result<(fs::File, String), String> {
    use std::io::Read;
    if !path.is_absolute() {
        return Err("Choose an absolute path to the Hacash fullnode executable.".into());
    }
    if !path.is_file() {
        return Err("nothing is at this path".into());
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1);
    }
    let mut file = options
        .open(path)
        .map_err(|e| format!("Cannot read full node. {e}"))?;
    let mut hash = Sha256::new();
    let mut block = [0u8; 32 * 1024];
    loop {
        let n = file
            .read(&mut block)
            .map_err(|e| format!("Cannot hash full node. {e}"))?;
        if n == 0 {
            break;
        }
        hash.update(&block[..n]);
    }
    Ok((file, hex::encode(hash.finalize())))
}

fn check_pin(path: &Path, pin: Option<&str>) -> Result<fs::File, String> {
    let Some(pin) = pin.filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        return Err(format!(
            "{VERIFY_ERROR} because this build has no valid SHA-256 pin. Install the matching HPAY package."
        ));
    };
    let (guard, digest) = read_digest(path).map_err(|e| format!("{VERIFY_ERROR}. {e}"))?;
    if !digest.eq_ignore_ascii_case(pin) {
        return Err(format!(
            "{VERIFY_ERROR}. Its SHA-256 digest differs from the one built into HPAY. Reinstall the matching package."
        ));
    }
    Ok(guard)
}

#[derive(Serialize, Deserialize)]
struct PickApproval {
    path: PathBuf,
    sha256: String,
}

fn approval_file() -> PathBuf {
    node_state_dir().join("approved-pick.json")
}

fn save_approval(record: &Path, choice: &PickApproval) -> Result<(), String> {
    let bytes = serde_json::to_vec(choice).map_err(|e| e.to_string())?;
    hacash_wallet_core::paths::secure_write(record, &bytes)
        .map_err(|e| format!("Cannot save the selected full node's SHA-256 approval. {e}"))
}

/// Only an explicit user choice may enroll an executable. Loading a saved
/// path, checking status and starting the node never create an approval.
pub fn approve_picked_binary(path: &Path) -> Result<(), String> {
    let (_guard, sha256) = read_digest(path)?;
    probe_node_binary(path)?;
    #[cfg(not(windows))]
    if read_digest(path)?.1 != sha256 {
        return Err(PICK_ERROR.into());
    }
    save_approval(
        &approval_file(),
        &PickApproval {
            path: path.into(),
            sha256,
        },
    )
}

pub(crate) fn forget_picked_binary() -> Result<(), String> {
    match fs::remove_file(approval_file()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Cannot clear the full node approval. {e}")),
    }
}

fn check_pick(path: &Path, record: &Path) -> Result<fs::File, String> {
    let approval: PickApproval = fs::read(record)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or(PICK_ERROR)?;
    if approval.path != path {
        return Err(PICK_ERROR.into());
    }
    let (guard, digest) = read_digest(path)?;
    if digest != approval.sha256 {
        return Err(PICK_ERROR.into());
    }
    Ok(guard)
}

pub(super) fn verify_binary(source: NodeBinarySource, path: &Path) -> Result<fs::File, String> {
    if !path.is_file() {
        return Err("nothing is at this path".into());
    }
    if source == NodeBinarySource::Picked {
        return check_pick(path, &approval_file());
    }
    check_pin(path, option_env!("HPAY_FULLNODE_SHA256"))
}

pub(super) fn integrity_problem(binary: &NodeBinaryReport) -> Option<&str> {
    binary
        .searched
        .iter()
        .map(|s| s.verdict.as_str())
        .find(|s| s.starts_with(VERIFY_ERROR))
}

const MAX_AGE: u64 = 3600;
const MAX_FUTURE: u64 = 300;

#[derive(Clone, Debug)]
pub struct OfficialReading {
    pub(super) height: u64,
    pub(super) anchor: ChainAnchor,
    pub(super) peers: u64,
    pub(super) timestamp: Option<u64>,
    pub(super) now: u64,
}

impl OfficialReading {
    pub(super) fn new(status: OfficialNodeStatus, now: u64) -> Self {
        let anchor = match (status.chain_id, status.block_one_hash.as_deref()) {
            (0, None) => ChainAnchor::NotYetAvailable,
            (0, Some(hash))
                if status.height > 0 && hash.eq_ignore_ascii_case(MAINNET_BLOCK_ONE_HASH) =>
            {
                ChainAnchor::Confirmed
            }
            _ => ChainAnchor::Wrong,
        };
        Self {
            anchor,
            height: status.height,
            peers: status.peers,
            timestamp: status.tip_timestamp_unix,
            now,
        }
    }
}

// Called only after decide() has checked the process, listener and data path.
pub(super) fn describe(
    mut report: NodeSupervisorReport,
    observed: &NodeObservations,
) -> NodeSupervisorReport {
    let Some(reading) = &observed.official else {
        let seconds = observed.alive_seconds.unwrap_or(0);
        if seconds > 30 {
            report.state = NodeState::Failed;
            report.headline = "Cannot read node status".into();
        } else {
            report.state = NodeState::Starting;
            report.headline = "Waiting for the local API".into();
        }
        report.detail = observed
            .api_error
            .as_deref()
            .unwrap_or("Waiting for the node to report its mainnet block and tip.")
            .chars()
            .take(240)
            .collect();
        return report;
    };
    let OfficialReading {
        anchor,
        height,
        timestamp,
        peers,
        now,
    } = *reading;
    let age = timestamp.map(|tip| now.saturating_sub(tip));
    let future = timestamp.is_some_and(|tip| tip > now.saturating_add(MAX_FUTURE));
    let fresh = !future && age.is_some_and(|age| age <= MAX_AGE);
    report.height = Some(height);
    report.peers_total = Some(peers);
    report.anchor = anchor;
    report.watching = watching_sentence(anchor, None);
    report.tip_timestamp_unix = timestamp;
    report.observed_unix = Some(now);
    report.tip_age_seconds = age;
    report.max_tip_age_seconds = Some(MAX_AGE);
    report.fresh = Some(fresh);
    report.reach = Some(format!(
        "Connected peers: {peers}. This node does not report the direction of each connection."
    ));

    report.state = NodeState::CatchingUp;
    report.headline = format!("Catching up at block {height}");
    if anchor == ChainAnchor::Wrong {
        report.state = NodeState::Failed;
        report.headline = "Wrong network".into();
        report.detail = "The chain ID or first block differs from Hacash mainnet. HPAY will not use this chain.".into();
        report.watching = report.detail.clone();
    } else if future {
        report.state = NodeState::Failed;
        report.headline = "Check your system clock".into();
        report.detail = "The latest block is more than five minutes ahead of this computer.".into();
    } else if peers == 0 {
        report.headline = "Waiting for peers".into();
        report.detail = "No peers are connected. HPAY will check the latest block again when the node connects.".into();
    } else if anchor != ChainAnchor::Confirmed {
        report.detail = "Waiting for the first mainnet block.".into();
    } else if height < HPAY_MAINNET_MIN_SAFE_HEIGHT {
        report.detail =
            format!("HPAY requires at least mainnet block {HPAY_MAINNET_MIN_SAFE_HEIGHT}.");
    } else if let Some(age) = age {
        report.detail = format!(
            "The latest block is {age} seconds old. HPAY checks for a block within the past {MAX_AGE} seconds."
        );
        if fresh {
            report.state = NodeState::Ready;
            report.headline = "Your node is up to date".into();
        }
    } else {
        report.detail = "Waiting for the latest block timestamp.".into();
    }
    report
}

pub(super) struct StorageSample {
    path: PathBuf,
    started: Instant,
    size: Option<u64>,
}

/// Logical file sizes only. A scan that hits any limit is unknown, never a partial total.
fn directory_size(path: &Path) -> Option<u64> {
    let started = Instant::now();
    let mut total = 0u64;
    let mut pending = vec![path.to_owned()];
    let mut budget = 8192usize;
    while let Some(dir) = pending.pop() {
        let meta = fs::symlink_metadata(&dir).ok()?;
        if !meta.is_dir() || linked(&meta) {
            return None;
        }
        for item in fs::read_dir(dir).ok()? {
            budget = budget.checked_sub(1)?;
            if started.elapsed() > Duration::from_millis(300) {
                return None;
            }
            let item = item.ok()?;
            let meta = item.metadata().ok()?;
            if linked(&meta) {
                return None;
            }
            if meta.is_dir() {
                pending.push(item.path());
            } else if meta.is_file() {
                total = total.checked_add(meta.len())?;
            }
        }
    }
    Some(total)
}

fn linked(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
    }
    #[cfg(not(windows))]
    {
        meta.is_symlink()
    }
}

pub(super) async fn storage_bytes(process: &NodeProcess, path: PathBuf) -> Option<u64> {
    let started = Instant::now();
    {
        let mut slot = process.storage.lock().ok()?;
        if let Some(sample) = slot.as_ref()
            && sample.path == path
            && sample.started.elapsed() < Duration::from_secs(60)
        {
            return sample.size;
        }
        *slot = Some(StorageSample {
            path: path.clone(),
            started,
            size: None,
        });
    }
    let size = tokio::task::spawn_blocking(move || directory_size(&path))
        .await
        .ok()?;
    if let Some(sample) = process.storage.lock().ok()?.as_mut()
        && sample.started == started
    {
        sample.size = size;
    }
    size
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binary(backend: &str) -> NodeBinaryReport {
        NodeBinaryReport {
            path: Some("fullnode".into()),
            source: Some(NodeBinarySource::Bundled),
            version: Some("full node v1.4.1".into()),
            database_type: Some(1),
            backend: Some(backend.into()),
            searched: Vec::new(),
            picked_path: None,
            picked_problem: None,
        }
    }

    #[test]
    fn official_db1_always_overrides_disabled_sync_without_changing_store() {
        use std::ffi::OsStr;
        for backend in ["sled", "leveldb-sys", "rusty-leveldb", "rocksdb"] {
            let mut report = binary(backend);
            for source in [NodeBinarySource::Bundled, NodeBinarySource::Picked] {
                report.source = Some(source);
                let mut cmd = Command::new("unused");
                cmd.env("HACASH_DB_SYNC", "0")
                    .env("HACASH_DATA_DIR", "wrong");
                configure_storage(&mut cmd, Some(&report));
                let env = cmd.get_envs().collect::<std::collections::HashMap<_, _>>();
                assert_eq!(env[OsStr::new("HACASH_DB_SYNC")], Some(OsStr::new("1")));
                assert_eq!(env[OsStr::new("HACASH_DATA_DIR")], None);
                assert!(
                    configuration(&report)
                        .plan
                        .data_dir
                        .ends_with(format!("mainnet-1.4.1-db1-{backend}"))
                );
                assert_eq!(stop_limit(Some(&report)), Duration::from_secs(90));
            }
        }
        let mut obs = observation();
        obs.stopping = true;
        let report = decide(&obs, "config");
        assert_eq!(report.state, NodeState::Stopping);
        assert!(!report.can_start && !report.can_stop);
        assert!(report.detail.contains("90 seconds"));
    }

    #[test]
    fn legacy_unrecognized_and_unchecked_children_keep_existing_sync_policy() {
        for (version, db) in [
            ("full node v1.0.10", 8),
            ("full node v1.4.10", 1),
            ("full node v1.4.1", 8),
        ] {
            let mut report = binary("sled");
            report.version = Some(version.into());
            report.database_type = Some(db);
            for child in [None, Some(&report)] {
                let mut cmd = Command::new("unused");
                configure_storage(&mut cmd, child);
                assert!(cmd.get_envs().all(|(key, _)| key != "HACASH_DB_SYNC"));
                assert_eq!(stop_limit(child), Duration::from_secs(20));
            }
        }
    }

    #[test]
    fn accepts_the_fullnode_banner_but_not_an_unknown_database_or_worker() {
        let line = "[Version] full node v1.4.1, build time: 2026/12/1 #1, database version: 1, backend: leveldb-sys.";
        let probe = parse_version_line(line).unwrap();
        assert_eq!(probe.database_type, Some(1));
        assert_eq!(probe.backend.as_deref(), Some("leveldb-sys"));
        assert!(validate_probe(&probe).is_ok());
        for invalid in [
            line.replace("leveldb-sys", "../../db"),
            line.replace("full node", "worker"),
            line.replace("1.4.1", "1.4.10"),
            line.replace("version: 1", "version: 2"),
        ] {
            assert!(validate_probe(&parse_version_line(&invalid).unwrap()).is_err());
        }
        let legacy = parse_version_line("[Version] full node v1.0.10, database type: 8.").unwrap();
        assert!(validate_probe(&legacy).is_ok());
    }

    #[test]
    fn separate_backend_stores_and_loopback_configuration_preserve_edits() {
        let mut cfg = configuration(&binary("sled"));
        let level = configuration(&binary("leveldb-sys"));
        assert_ne!(cfg.path, level.path);
        assert_ne!(cfg.plan.data_dir, level.plan.data_dir);
        assert_ne!(cfg.path, node_config_path());
        assert_ne!(cfg.plan.data_dir, node_data_dir());
        let temp = tempfile::tempdir().unwrap();
        cfg.plan.data_dir = temp.path().join("A #folder;path");
        cfg.plan.api_port = 18081;
        cfg.plan.p2p_port = 13338;
        cfg.path = temp.path().join("node.ini");
        assert_eq!(cfg.write().unwrap(), ConfigWrite::Written);
        assert_eq!(cfg.write().unwrap(), ConfigWrite::Unchanged);
        let ini = fs::read_to_string(&cfg.path).unwrap();
        assert!(ini.contains(&format!(
            "[engine]\ndata_dir = \"{}\"\nfast_sync = false",
            cfg.plan.data_dir.display()
        )));
        assert!(ini.contains("[p2p]\nlisten_ip = 0.0.0.0\nlisten_port = 13338\nboot_nodes = "));
        assert!(ini.contains("[server]\nenable = true\nlisten_ip = 127.0.0.1\nlisten_port = 18081\ndebug_routes = false"));
        assert!(ini.contains("[mint]\nchain_id = 0"));
        assert!(ini.contains("[miner]\nenable = false"));
        assert!(ini.contains("[diamond_miner]\nenable = false"));
        assert!(!ini.contains("[node]"));
        let edited = ini.replace("127.0.0.1", "0.0.0.0");
        fs::write(&cfg.path, &edited).unwrap();
        assert!(cfg.write().is_err());
        assert!(matches!(cfg.inspect(), Some(ConfigWrite::LeftAlone { .. })));
        assert_eq!(fs::read_to_string(&cfg.path).unwrap(), edited);
        cfg.plan.data_dir = temp.path().join("bad\n[server]");
        assert!(cfg.render().is_err());
    }

    #[test]
    fn manual_picks_require_the_same_path_and_bytes_before_any_probe() {
        let temp = tempfile::tempdir().unwrap();
        let record = temp.path().join("node/approval.json");
        let exe = temp.path().join("node.exe");
        let copy = temp.path().join("copy.exe");
        fs::write(&exe, b"inert fixture").unwrap();
        fs::copy(&exe, &copy).unwrap();
        assert!(check_pick(&exe, &record).is_err());
        let pick = PickApproval {
            path: exe.clone(),
            sha256: read_digest(&exe).unwrap().1,
        };
        save_approval(&record, &pick).unwrap();
        assert!(check_pick(&exe, &record).is_ok());
        assert!(check_pick(&copy, &record).is_err());
        #[cfg(windows)]
        {
            let _guard = check_pick(&exe, &record).unwrap();
            assert!(fs::write(&exe, b"blocked").is_err());
        }
        fs::write(&exe, b"changed").unwrap();
        assert!(check_pick(&exe, &record).is_err());
        fs::write(&record, b"truncated").unwrap();
        assert!(check_pick(&exe, &record).is_err());
    }

    #[test]
    fn automatic_paths_require_the_built_in_digest_before_probing() {
        let temp = tempfile::tempdir().unwrap();
        let exe = temp.path().join("node");
        fs::write(&exe, b"inert fixture").unwrap();
        let pin = hex::encode(Sha256::digest(b"inert fixture"));
        assert!(check_pin(&exe, None).is_err());
        assert!(check_pin(&exe, Some("bad pin")).is_err());
        assert!(check_pin(&exe, Some(&pin)).is_ok());
        fs::write(&exe, b"changed").unwrap();
        assert!(check_pin(&exe, Some(&pin)).is_err());
    }

    fn observation() -> NodeObservations {
        let status = OfficialNodeStatus {
            chain_id: 0,
            height: 800_000,
            peers: 7,
            block_one_hash: Some(MAINNET_BLOCK_ONE_HASH.into()),
            tip_timestamp_unix: Some(1_000_000),
        };
        NodeObservations {
            binary: Some(binary("sled")),
            ours_alive: true,
            our_api_line: Some("[Api Server] listening on http://127.0.0.1:8080".into()),
            api_port_holder: ApiPortHolder::OurChild { pid: 3 },
            api_port: 8080,
            official: Some(OfficialReading::new(status, 1_000_123)),
            ..Default::default()
        }
    }

    #[test]
    fn official_status_reports_only_measured_facts() {
        let obs = observation();
        let report = decide(&obs, "config");
        assert_eq!(report.state, NodeState::Ready);
        assert_eq!(report.height, Some(800_000));
        assert_eq!(report.tip_age_seconds, Some(123));
        assert_eq!(report.peers_total, Some(7));
        assert!(report.peers_inbound.is_none() && report.peers_outbound.is_none());
        assert_eq!(
            serde_json::to_value(report.profile).unwrap(),
            "official_1_4_1"
        );
        assert!(obs.capabilities.is_none());
    }

    #[test]
    fn anchor_compares_both_network_and_hash() {
        for (chain_id, hash, anchor) in [
            (7, Some(MAINNET_BLOCK_ONE_HASH), ChainAnchor::Wrong),
            (0, Some("incorrect"), ChainAnchor::Wrong),
            (0, None, ChainAnchor::NotYetAvailable),
        ] {
            let status = OfficialNodeStatus {
                chain_id,
                height: 800_000,
                peers: 3,
                block_one_hash: hash.map(str::to_owned),
                tip_timestamp_unix: Some(100),
            };
            let reading = OfficialReading::new(status, 150);
            assert_eq!(reading.anchor, anchor);
            let mut obs = observation();
            obs.official = Some(reading);
            assert_ne!(decide(&obs, "config").state, NodeState::Ready);
        }
    }

    #[test]
    fn stale_future_offline_and_unowned_nodes_cannot_report_ready() {
        for timestamp in [
            None,
            Some(1_000_123 - MAX_AGE - 1),
            Some(1_000_123 + MAX_FUTURE + 1),
        ] {
            let mut obs = observation();
            obs.official.as_mut().unwrap().timestamp = timestamp;
            let report = decide(&obs, "config");
            assert_ne!(report.state, NodeState::Ready);
            assert_eq!(report.fresh, Some(false));
        }
        let mut obs = observation();
        obs.official.as_mut().unwrap().peers = 0;
        assert_eq!(decide(&obs, "config").state, NodeState::CatchingUp);
        let mut obs = observation();
        obs.official.as_mut().unwrap().height = HPAY_MAINNET_MIN_SAFE_HEIGHT - 1;
        assert_ne!(decide(&obs, "config").state, NodeState::Ready);
        let mut obs = observation();
        obs.api_port_holder = ApiPortHolder::Stranger { pid: 42 };
        let report = decide(&obs, "config");
        assert_eq!(report.state, NodeState::Failed);
        assert_eq!(report.height, None);
        assert_eq!(report.peers_total, None);
    }

    #[tokio::test]
    async fn storage_is_sampled_instead_of_rescanned_on_each_poll() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("block");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("data"), b"abcd").unwrap();
        fs::write(temp.path().join("node.id"), b"012").unwrap();
        let process = NodeProcess::new();
        assert_eq!(
            storage_bytes(&process, temp.path().to_owned()).await,
            Some(7)
        );
        fs::write(dir.join("data"), b"abcde").unwrap();
        assert_eq!(
            storage_bytes(&process, temp.path().to_owned()).await,
            Some(7)
        );
    }

    #[test]
    fn understands_replay_and_bind_errors_from_the_new_node() {
        let output = NodeOutput::default();
        output.observe(r"[app] storage block=C:\Node data\block state=C:\Node data\state_v1 vmlog=C:\Node data\vmlog");
        assert_eq!(output.engine_data_dir().as_deref(), Some(r"C:\Node data"));
        output.observe("[Engine] data: /tmp/chain, replay (3456)");
        assert_eq!(output.engine_data_dir().as_deref(), Some("/tmp/chain"));
        output.observe("Error: api bind 127.0.0.1:8080 failed: busy");
        assert!(output.api_bind_error().is_some());
    }

    #[test]
    fn stopping_during_an_async_probe_cancels_the_pending_start() {
        let process = NodeProcess::new();
        let previous = process.stop_epoch.load(Ordering::SeqCst);
        assert!(!stop_managed_node(&process, Duration::ZERO).unwrap());
        let lock = tempfile::tempfile().unwrap();
        let result = launch_checked(
            &process,
            Path::new("missing"),
            &[],
            &NodeConfigPlan::standard(),
            lock,
            Some((previous, binary("sled"))),
        );
        assert!(result.unwrap_err().contains("cancelled"));
    }
}
