import { useRef, useState } from "react";
import {
  api, type ChainHistoryCursor, type ChainHistoryPage, type PrivacySettings, type WalletStatus,
} from "../api";
import { useMobileText } from "../mobileText";

type Props = {
  status: WalletStatus | null;
  privacy: PrivacySettings;
  busy: boolean;
};

export default function ChainHistory({ status, privacy, busy }: Props) {
  if (!status?.address || status.locked || status.hardware_signing_mode === "airgap_only") return null;
  // Replacing the component discards its cursor, results and any outstanding
  // response whenever the current account, node, network or privacy changes.
  const identity = JSON.stringify([status.address, status.network_mode, status.node_url,
    privacy.hide_balances, privacy.hide_addresses, privacy.store_tx_history]);
  return <ScanPanel key={identity} status={status} privacy={privacy} busy={busy} />;
}

function ScanPanel({ status, privacy, busy }: Props) {
  const tr = useMobileText();
  const [page, setPage] = useState<ChainHistoryPage | null>(null);
  const [failed, setFailed] = useState(false);
  const [scanning, setScanning] = useState(false);
  const request = useRef(false);
  const disabled = busy || scanning;
  const labels = {
    received: tr("Received", "Λήψη"),
    sent: tr("Sent", "Αποστολή"),
    self: tr("Self transfer", "Μεταφορά στον εαυτό σου"),
  };

  async function scan(cursor: ChainHistoryCursor | null) {
    if (busy || request.current) return;
    request.current = true;
    setScanning(true);
    setFailed(false);
    try {
      setPage(await api.chainHistory(cursor));
    } catch {
      setPage(null);
      setFailed(true);
    } finally {
      request.current = false;
      setScanning(false);
    }
  }

  return (
    <section className="card mobile-chain-history" aria-busy={scanning}>
      <header>
        <h2>{tr("On-chain transfers", "Μεταφορές στην αλυσίδα")}</h2>
        <span className="badge">{status?.network_mode}</span>
      </header>
      <p className="muted small">
        {tr("Check the selected node for incoming and outgoing transfers. Each scan covers up to 20 blocks and 48 transactions. Results stay on this screen only.",
          "Έλεγξε τον επιλεγμένο κόμβο για εισερχόμενες και εξερχόμενες μεταφορές. Κάθε έλεγχος καλύπτει έως 20 μπλοκ και 48 συναλλαγές. Τα αποτελέσματα μένουν μόνο σε αυτή την οθόνη.")}
      </p>
      <button type="button" className="primary" disabled={disabled} onClick={() => void scan(null)}>
        {scanning ? tr("Scanning…", "Έλεγχος…") : tr("Scan latest blocks", "Έλεγχος πρόσφατων μπλοκ")}
      </button>
      {failed && <p role="alert" className="error">{tr(
        "The scan was incomplete or the chain changed. Check the node and retry from the latest block.",
        "Ο έλεγχος διακόπηκε ή άλλαξε η αλυσίδα. Έλεγξε τον κόμβο και ξεκίνησε ξανά από το πιο πρόσφατο μπλοκ.",
      )}</p>}
      {page && (
        <>
          <p role="status" className="muted small">
            {tr("Blocks", "Μπλοκ")} {page.upper} → {page.lower} · {tr("Transfers", "Μεταφορές")} {page.transfers.length}
          </p>
          {!!page.next && (
            <button type="button" disabled={disabled} onClick={() => void scan(page.next)}>
              {tr("Scan older transactions", "Έλεγχος παλαιότερων συναλλαγών")}
            </button>
          )}
          {page.transfers.map((entry, index) => (
            <article key={`${entry.height}-${index}-${entry.tx}`}>
              <header>
                <strong className={entry.flow}>{labels[entry.flow]}</strong>
                <strong>{privacy.hide_balances ? "••••" : entry.quantity} {entry.asset}</strong>
              </header>
              <p className="muted small">#{entry.height} · {new Date(entry.time * 1000).toLocaleString()}</p>
              {!privacy.hide_addresses && (
                <details>
                  <summary>{tr("Transaction details", "Στοιχεία συναλλαγής")}</summary>
                  <p>{entry.flow === "received" ? tr("From", "Από") : tr("To", "Προς")}</p>
                  <code>{entry.peer}</code>
                  <p>{tr("Transaction ID", "Αναγνωριστικό συναλλαγής")}</p>
                  <code>{entry.tx}</code>
                </details>
              )}
            </article>
          ))}
          <button type="button" disabled={disabled} onClick={() => setPage(null)}>
            {tr("Dismiss results", "Κλείσιμο αποτελεσμάτων")}
          </button>
        </>
      )}
    </section>
  );
}
