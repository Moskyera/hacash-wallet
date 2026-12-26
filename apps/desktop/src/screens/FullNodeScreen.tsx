import { useDesktopText } from "../desktopCopy";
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

function connectionHint(report: NodeSupervisorReport | null, tr: import("../desktopCopy").DesktopText): string {
  if (!report) return tr("Checking the local node.", "Έλεγχος του τοπικού κόμβου.");
  if (report.anchor === "wrong") return tr("Wrong chain. Check the node before continuing.", "Λάθος αλυσίδα. Έλεγξε τον κόμβο πριν συνεχίσεις.");
  if (report.state === "foreign") return tr("Another app runs this node. Use Settings to configure its URL.", "Ο κόμβος εκτελείται από άλλη εφαρμογή. Όρισε τη διεύθυνσή του στις Ρυθμίσεις.");
  if (!report.ours) return tr("Start a local node and let it catch up before switching.", "Εκκίνησε τον τοπικό κόμβο και περίμενε να συγχρονιστεί πριν συνδεθείς σε αυτόν.");
  if (report.state !== "ready" || !report.fresh || report.anchor !== "confirmed") {
    return tr("Waiting for a recent block and a verified Hacash mainnet chain.", "Αναμονή πρόσφατου μπλοκ και επαλήθευσης της αλυσίδας του κύριου δικτύου Hacash.");
  }
  if (report.api_port_holder.holder !== "our_child") return tr("HPAY cannot confirm who owns the API port. Verify it independently before selecting a URL in Settings.", "Το HPAY δεν μπορεί να επιβεβαιώσει ποιος χρησιμοποιεί τη θύρα API. Έλεγξέ το πριν επιλέξεις διεύθυνση στις Ρυθμίσεις.");
  if (peerCount(report) === 0) return tr("Waiting for a peer connection.", "Αναμονή σύνδεσης με άλλον κόμβο.");
  return tr("Switching turns off automatic failover. If the node stops, this wallet stays on its local URL.", "Η αλλαγή απενεργοποιεί την αυτόματη μετάβαση σε εφεδρικό κόμβο. Αν ο κόμβος σταματήσει, το πορτοφόλι θα διατηρήσει την τοπική διεύθυνση.");
}

export default function FullNodeScreen({
  status, settings, busy, onSave, onSettings, onInfo, onError,
}: Props) {
  const tr = useDesktopText();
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
        ? tr("No newer HPAY desktop release was found.", "Δεν βρέθηκε νεότερη έκδοση του HPAY για υπολογιστές.")
        : tr("A newer HPAY release is available. Review its full node compatibility before installing.", "Υπάρχει νεότερη έκδοση του HPAY. Έλεγξε τη συμβατότητά της με τον πλήρη κόμβο πριν την εγκατάσταση."));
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
        onError(tr("Local node status changed. Check the latest report before switching.", "Η κατάσταση του τοπικού κόμβου άλλαξε. Έλεγξε την τελευταία αναφορά πριν συνδεθείς."));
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
    <section className="full-node-page panel" aria-label={tr("Full node controls", "Διαχείριση πλήρους κόμβου")}>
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
                  <span className="node-kicker">{tr("Wallet connection", "Σύνδεση πορτοφολιού")}</span>
                  <h2>{publicNode ? tr("Light Wallet", "Ελαφρύ πορτοφόλι") : local && useLocal ? tr("Full Node Wallet", "Πορτοφόλι με πλήρη κόμβο") : walletNodeLabel(activeUrl, tr)}</h2>
                  <code>{status.node_url}</code>
                </div>
                <button type="button" disabled={selecting} onClick={onSettings}>{tr("Network settings", "Ρυθμίσεις δικτύου")}</button>
              </div>
              {!mainnet ? (
                <p className="node-warn">{tr("This supervisor runs mainnet. Your wallet is on testnet.", "Ο τοπικός κόμβος λειτουργεί στο κύριο δίκτυο. Το πορτοφόλι σου βρίσκεται στο δοκιμαστικό δίκτυο.")}</p>
              ) : (
                <>
                  {(!local || settings?.auto_node_failover) && (
                    <div className="node-connection-row">
                      <p className="muted">{connectionHint(report, tr)}</p>
                      <button type="button" className={useLocal ? "primary" : ""}
                        disabled={!canSwitch || !useLocal}
                        onClick={() => report && void selectLocal(report)}>
                        {local ? tr("Use local only", "Μόνο τοπικός κόμβος") : tr("Use my full node", "Σύνδεση στον κόμβο μου")}
                      </button>
                    </div>
                  )}
                  {local && settings && !settings.auto_node_failover && (
                    <p className={useLocal ? "muted" : "node-warn"}>
                      {useLocal ? tr("Automatic failover is off. Stopping this node interrupts wallet access.", "Η αυτόματη εναλλαγή είναι ανενεργή. Αν σταματήσεις τον κόμβο, το πορτοφόλι θα αποσυνδεθεί.") :
                        tr("Your wallet points to this port, but the managed node is unavailable or unverified.", "Το πορτοφόλι χρησιμοποιεί αυτή τη θύρα. Ο τοπικός κόμβος δεν είναι διαθέσιμος ή δεν έχει επαληθευτεί.")}
                    </p>
                  )}
                  {!publicNode && !confirmLight && (
                    <button className="node-text-link" type="button" disabled={!canSwitch}
                      onClick={() => setConfirmLight(true)}>
                      {tr("Switch to Light Wallet", "Μετάβαση σε ελαφρύ πορτοφόλι")}
                    </button>
                  )}
                  {!publicNode && confirmLight && (
                    <div className="node-public-confirm">
                      <p>{tr("Use", "Χρήση του")} <code>{OFFICIAL_NODE_URL}</code> {tr(
                        "over unencrypted HTTP? Your address and queries are visible on the network. The local process and its startup preference stay unchanged.",
                        "μέσω μη κρυπτογραφημένου HTTP; Η διεύθυνση και τα ερωτήματά σου είναι ορατά στο δίκτυο. Η τοπική διεργασία και η ρύθμιση εκκίνησης μένουν ως έχουν.",
                      )}</p>
                      <div className="node-actions">
                        <button type="button" disabled={!canSwitch} onClick={() => {
                          setConfirmLight(false);
                          onSave(OFFICIAL_NODE_URL, fallbacks, false);
                        }}>{tr("Use public node", "Σύνδεση σε δημόσιο κόμβο")}</button>
                        <button type="button" disabled={selecting} onClick={() => setConfirmLight(false)}>{tr("Cancel", "Ακύρωση")}</button>
                      </div>
                    </div>
                  )}
                </>
              )}
              <label className="check-row node-startup">
                <input type="checkbox" checked={autoStart === true}
                  disabled={selecting || autoStart === null || (!autoStart && (!mainnet || !report?.binary.path))}
                  onChange={(event) => void changeStartup(event.target.checked)} />
                {tr("Start the local node when HPAY opens", "Αυτόματη εκκίνηση τοπικού κόμβου όταν ανοίγει το HPAY")}
              </label>
              {startupError && <p className="node-warn">{tr("Startup setting unavailable.", "Η ρύθμιση εκκίνησης δεν είναι διαθέσιμη.")} {startupError}</p>}
            </div>
          );
        }}
      </NodeSupervisorPanel>
      <div className="node-maintenance">
        <div>
          <strong>{tr("HPAY bundle updates", "Ενημερώσεις πακέτου HPAY")}</strong>
          <p>{tr("Check GitHub for a newer desktop release. HPAY never replaces a running node.", "Έλεγχος στο GitHub για νεότερη έκδοση υπολογιστή. Το HPAY δεν αντικαθιστά ποτέ ενεργό κόμβο.")}</p>
          {updateNote && <p role="status">{updateNote}</p>}
        </div>
        <button type="button" disabled={checking} onClick={() => void checkBundle()}>
          {checking ? tr("Checking…", "Έλεγχος…") : tr("Check for updates", "Έλεγχος για ενημερώσεις")}
        </button>
        <button type="button" onClick={() => void open(RELEASES).catch((error) => onError(formatInvokeError(error)))}>
          {tr("View releases ↗", "Προβολή εκδόσεων ↗")}
        </button>
      </div>
    </section>
  );
}
