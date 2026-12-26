import { OFFICIAL_NODE_URL, isOfficialNodeUrl } from "@hacash/wallet-ui";
import { open } from "@tauri-apps/plugin-shell";
import { useEffect, useRef, useState } from "react";
import { api, type NodeSupervisorReport, type WalletSettings, type WalletStatus } from "../api";
import NodeSupervisorPanel from "../components/NodeSupervisorPanel";
import { formatInvokeError } from "../formatInvokeError";
import { canAdoptNode, peerCount, walletNodeLabel } from "../nodeSupervisor";
import { WALLET_VERSION } from "../walletVersion";

type Props = {
  status: WalletStatus;
  settings: WalletSettings | null;
  busy: boolean;
  onSave: (nodeUrl: string, fallbackUrls: string[], autoFailover: boolean) => void;
  onSettings: () => void;
  onInfo: (msg: string) => void;
  onError: (msg: string) => void;
};

const RELEASES = "https://github.com/Moskyera/hacash-wallet/releases";

function connectionHint(report: NodeSupervisorReport | null): string {
  if (!report) return "Checking the local node.";
  if (report.anchor === "wrong") return "Wrong chain. Check the node before continuing.";
  if (report.state === "foreign") return "Another app runs this node. Use Settings to configure its URL.";
  if (!report.ours) return "Start a local node and let it catch up before switching.";
  if (report.state !== "ready" || !report.fresh || report.anchor !== "confirmed") {
    return "Waiting for a recent block and a verified Hacash mainnet chain.";
  }
  if (report.api_port_holder.holder !== "our_child") return "HPAY cannot confirm who owns the API port. Verify it independently before selecting a URL in Settings.";
  if (peerCount(report) === 0) return "Waiting for a peer connection.";
  return "Switching turns off automatic failover. If the node stops, this wallet stays on its local URL.";
}

export default function FullNodeScreen({
  status, settings, busy, onSave, onSettings, onInfo, onError,
}: Props) {
  const [autoStart, setAutoStart] = useState<boolean | null>(null);
  const [startupError, setStartupError] = useState("");
  const [pending, setPending] = useState(false);
  const [confirmLight, setConfirmLight] = useState(false);
  const [checking, setChecking] = useState(false);
  const [updateNote, setUpdateNote] = useState("");
  const checkBundle = async () => {
    setChecking(true);
    try {
      const result = await api.checkAppUpdate(WALLET_VERSION);
      setUpdateNote(result.status === "up_to_date"
        ? "No newer HPAY desktop release was found."
        : "A newer HPAY release is available. Review its full node compatibility before installing.");
    } catch (error) {
      setUpdateNote(formatInvokeError(error));
    } finally { setChecking(false); }
  };
  const active = useRef(true);
  const mainnet = status.network_mode === "mainnet";
  const activeUrl = status.node_url.replace(/\/+$/, "");
  const publicNode = isOfficialNodeUrl(activeUrl);
  const fallbacks = settings?.node_fallback_urls ?? [];

  useEffect(() => {
    let cancelled = false;
    active.current = true;
    api.nodeAutoStart()
      .then((enabled) => { if (!cancelled) setAutoStart(enabled); })
      .catch((error) => { if (!cancelled) setStartupError(formatInvokeError(error)); });
    return () => { cancelled = true; active.current = false; };
  }, []);
  useEffect(() => { setConfirmLight(false); }, [activeUrl]);

  const changeStartup = async (enabled: boolean) => {
    setPending(true);
    try {
      await api.setNodeAutoStart(enabled);
      setAutoStart(enabled);
    } catch (error) {
      onError(formatInvokeError(error));
    } finally {
      setPending(false);
    }
  };

  const selectLocal = async (shown: NodeSupervisorReport) => {
    setPending(true);
    try {
      // A three-second-old report can belong to an exited node. Never
      // switch on the basis of an old height, another process or another URL.
      const current = await api.nodeSupervisorStatus();
      if (!active.current) return;
      if (!canAdoptNode(current) || !canAdoptNode(shown) ||
          current.api_url !== shown.api_url ||
          current.api_port_holder.holder !== "our_child" ||
          shown.api_port_holder.holder !== "our_child" ||
          current.api_port_holder.pid !== shown.api_port_holder.pid) {
        onError("Local node status changed. Check the latest report before switching.");
        return;
      }
      onSave(current.api_url, fallbacks, false);
    } catch (error) {
      onError(formatInvokeError(error));
    } finally {
      setPending(false);
    }
  };

  return (
    <section className="full-node-page panel" aria-label="Full node controls">
      <NodeSupervisorPanel onInfo={onInfo} onError={onError} disabled={pending || busy || !mainnet}>
        {(report, changing) => {
          const selecting = busy || pending || changing;
          const local = activeUrl === report?.api_url;
          const canSwitch = mainnet && !!settings && !selecting;
          const useLocal = !!report && canAdoptNode(report);
          return (
            <div className="node-connection">
              <div className="node-connection-heading">
                <div>
                  <span className="node-kicker">Wallet connection</span>
                  <h2>{publicNode ? "Light Wallet" : local && useLocal ? "Full Node Wallet" : walletNodeLabel(activeUrl)}</h2>
                  <code>{status.node_url}</code>
                </div>
                <button type="button" disabled={selecting} onClick={onSettings}>Network settings</button>
              </div>
              {!mainnet ? (
                <p className="node-warn">This supervisor runs mainnet. Your wallet is on testnet.</p>
              ) : (
                <>
                  {(!local || settings?.auto_node_failover) && (
                    <div className="node-connection-row">
                      <p className="muted">{connectionHint(report)}</p>
                      <button type="button" className={useLocal ? "primary" : ""}
                        disabled={!canSwitch || !useLocal}
                        onClick={() => report && void selectLocal(report)}>
                        {local ? "Use local only" : "Use my full node"}
                      </button>
                    </div>
                  )}
                  {local && settings && !settings.auto_node_failover && (
                    <p className={useLocal ? "muted" : "node-warn"}>
                      {useLocal ? "Automatic failover is off. Stopping this node interrupts wallet access." :
                        "Your wallet points to this port, but the managed node is unavailable or unverified."}
                    </p>
                  )}
                  {!publicNode && !confirmLight && (
                    <button className="node-text-link" type="button" disabled={!canSwitch}
                      onClick={() => setConfirmLight(true)}>
                      Switch to Light Wallet
                    </button>
                  )}
                  {!publicNode && confirmLight && (
                    <div className="node-public-confirm">
                      <p>Use <code>{OFFICIAL_NODE_URL}</code> over unencrypted HTTP?
                        Your address and queries are visible on the network. The local process and its startup preference stay unchanged.</p>
                      <div className="node-actions">
                        <button type="button" disabled={!canSwitch} onClick={() => {
                          setConfirmLight(false);
                          onSave(OFFICIAL_NODE_URL, fallbacks, false);
                        }}>Use public node</button>
                        <button type="button" disabled={selecting} onClick={() => setConfirmLight(false)}>Cancel</button>
                      </div>
                    </div>
                  )}
                </>
              )}
              <label className="check-row node-startup">
                <input type="checkbox" checked={autoStart === true}
                  disabled={selecting || autoStart === null || (!autoStart && (!mainnet || !report?.binary.path))}
                  onChange={(event) => void changeStartup(event.target.checked)} />
                Start the local node when HPAY opens
              </label>
              {startupError && <p className="node-warn">Startup setting unavailable. {startupError}</p>}
            </div>
          );
        }}
      </NodeSupervisorPanel>
      <div className="node-maintenance">
        <div>
          <strong>HPAY bundle updates</strong>
          <p>Check GitHub for a newer desktop release. HPAY never replaces a running node.</p>
          {updateNote && <p role="status">{updateNote}</p>}
        </div>
        <button type="button" disabled={checking} onClick={() => void checkBundle()}>
          {checking ? "Checking…" : "Check for updates"}
        </button>
        <button type="button" onClick={() => void open(RELEASES).catch((error) => onError(formatInvokeError(error)))}>
          View releases ↗
        </button>
      </div>
    </section>
  );
}
