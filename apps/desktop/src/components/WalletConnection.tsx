import { useDesktopText } from "../desktopCopy";
import { useEffect, useState } from "react";
import { api, type NodeSupervisorReport, type WalletStatus } from "../api";
import { nodeHeadline } from "../nodeGreek";
import { canAdoptNode, peerCount, walletNodeLabel } from "../nodeSupervisor";

export default function WalletConnection({ status, onOpen }: {
  status: WalletStatus | null;
  onOpen: () => void;
}) {
  const tr = useDesktopText();
  const [observed, setObserved] = useState<NodeSupervisorReport | null>(null);
  const endpoint = status?.node_url.replace(/\/+$/, "");
  const local = walletNodeLabel(endpoint) === "Local API";
  const observe = local && status?.hardware_signing_mode !== "airgap_only" && status?.network_mode === "mainnet";
  useEffect(() => {
    setObserved(null);
    if (!observe) return;
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      try {
        const report = await api.nodeSupervisorStatus();
        if (active) setObserved(report.api_url === endpoint ? report : null);
      } catch {
        if (active) setObserved(null);
      }
      if (active) timer = setTimeout(poll, 12000);
    };
    void poll();
    return () => {active = false; clearTimeout(timer)};
  }, [observe, endpoint]);
  const report = observe && observed?.api_url === endpoint ? observed : null;
  const verified = report && canAdoptNode(report);
  const age = report?.tip_age_seconds;
  const peers = report ? peerCount(report) : null;
  return (
    <button className="portfolio-connection" type="button" onClick={onOpen}>
      <span className="connection-title">
        <span>{verified ? tr("Full Node", "Πλήρης κόμβος") : walletNodeLabel(endpoint, tr)}</span>
        <span aria-hidden>→</span>
      </span>
      <span className="connection-detail">
        {verified && report.height != null ?
          [`${tr("Block", "Μπλοκ")} ${report.height.toLocaleString()}`, peers != null ? `${peers} ${tr("peers", "συνδέσεις")}` : null, age != null ? tr(`${Math.floor(age / 60)}m ago`, `πριν από ${Math.floor(age / 60)} λ.`) : null].filter(Boolean).join(" · ")
          : report?.ours ? tr(report.headline, nodeHeadline(report)) : tr("Manage your full node", "Διαχείριση πλήρους κόμβου")}
      </span>
    </button>
  );
}
