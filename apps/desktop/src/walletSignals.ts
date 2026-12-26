import type { AssetSummary, NodeSupervisorReport, WalletStatus } from "./api";
import { splitNativeAssets } from "./husd";
import { canAdoptNode, peerCount } from "./nodeSupervisor";

export function sessionForNotices(status?: WalletStatus | null) {
  if (!status?.has_wallet || !status.address || status.locked || !status.node_url ||
      status.hardware_signing_mode === "airgap_only" || status.seconds_until_lock === 0) return null;
  return JSON.stringify([status.address, status.network_mode, status.node_url, status.channel_id,
    status.hardware_signing_mode, status.privacy.hide_balances]);
}

const valid = (value: number) => Number.isSafeInteger(value) && value >= 0;
const MAX_GAP = 45_000;
const MIN_REPEAT = 10_000;

// A balance change cannot identify a transaction. Require two fresh readings
// on the same side of the previous balance, including for downward moves so a
// single transient zero followed by recovery does not trigger a receipt.
export function balanceObserver(network: WalletStatus["network_mode"]) {
  const values = new Map<string, { base: number | bigint; pending?: { up: boolean; at: number } }>();
  let last: number | undefined;
  return (assets: AssetSummary | null, now: number): boolean => {
    if (!assets || (last != null && (now < last || now - last > MAX_GAP))) values.clear();
    last = now;
    if (!assets) return false;
    const btc = assets.btc_wallet_satoshi + assets.btc_channel_satoshi;
    const husd = assets.native_assets_available === true
      ? splitNativeAssets(assets.native_assets, network).husd : null;
    const readings = {
      hac: Number.isFinite(assets.hac_mei) && assets.hac_mei >= 0 ? assets.hac_mei : null,
      diamonds: valid(assets.hacd_count) ? assets.hacd_count : null,
      btc: valid(assets.btc_wallet_satoshi) && valid(assets.btc_channel_satoshi) && valid(btc) ? btc : null,
      husd: husd == null ? null : BigInt(husd),
    };
    let increase = false;
    for (const [asset, value] of Object.entries(readings)) {
      if (value == null) { values.delete(asset); continue; }
      const previous = values.get(asset);
      if (!previous || previous.base === value) {
        values.set(asset, { base: value });
        continue;
      }
      const up = value > previous.base;
      if (previous.pending?.up !== up) previous.pending = { up, at: now };
      else if (now - previous.pending.at >= MIN_REPEAT) {
        values.set(asset, { base: value });
        increase ||= up;
      }
    }
    return increase;
  };
}

// A ready status at launch, a restarted PID, a peer reconnect, or a stale
// snapshot is not a completed sync. Observe real height progress in one run.
export function syncObserver() {
  let syncing: { id: string; height: number; at: number } | null = null;
  let notified: string | null = null;
  return (report: NodeSupervisorReport | null, now: number): boolean => {
    const before = syncing;
    syncing = null;
    if (!report?.ours || report.anchor !== "confirmed" || report.api_port_holder.holder !== "our_child" ||
        !(report.api_port_holder.pid > 0) || report.api_url !== `http://127.0.0.1:${report.api_port}` ||
        report.height == null || !valid(report.height) || report.height === 0 ||
        report.observed_unix == null || !valid(report.observed_unix) ||
        Math.abs(report.observed_unix * 1000 - now) > 15_000) return false;
    const id = JSON.stringify([report.api_url, report.api_port_holder.pid, report.data_dir]);
    if (report.state === "catching_up" && report.fresh === false) {
      syncing = { id, height: report.height, at: now };
      return false;
    }
    const peers = peerCount(report);
    if (!before || before.id !== id || notified === id || before.at >= now || now - before.at > MAX_GAP ||
        report.height <= before.height || !canAdoptNode(report) ||
        peers == null || !valid(peers) || peers === 0 ||
        report.tip_age_seconds == null || !valid(report.tip_age_seconds) ||
        report.max_tip_age_seconds == null || !valid(report.max_tip_age_seconds) ||
        report.tip_age_seconds > report.max_tip_age_seconds) return false;
    notified = id;
    return true;
  };
}
