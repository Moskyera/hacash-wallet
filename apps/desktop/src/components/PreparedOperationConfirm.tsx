import { useDesktopText } from "../desktopCopy";
import { useEffect, useState } from "react";
import {
  subscribePreparedConfirmation,
  type PendingConfirmation,
} from "../preparedConfirm";

/**
 * The authoritative view of what is about to be signed.
 *
 * Every field here is built by the wallet core from the transaction it will
 * actually execute, not from anything the rest of this interface supplied. It is
 * shown immediately before the platform ceremony so the user approves the same
 * operation the core has committed to.
 */
export default function PreparedOperationConfirm() {
  const tr = useDesktopText();
  const [pending, setPending] = useState<PendingConfirmation | null>(null);

  useEffect(() => subscribePreparedConfirmation(setPending), []);

  useEffect(() => {
    if (!pending) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") pending.resolve(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [pending]);

  if (!pending) return null;
  const { view } = pending;
  // Translate labels only. The core's exact summary, field values and digest
  // are always visible in their original form during signing.
  const labels: Record<string, string> = {
    Recipient: "Παραλήπτης", "Asset serial": "Αριθμός στοιχείου", Amount: "Ποσό σε ελάχιστες μονάδες",
    "Network fee": "Τέλος δικτύου", "HUSD amount": "Ποσό HUSD", Connection: "Σύνδεση",
    "Transaction type": "Τύπος συναλλαγής", "Body SHA-256": "SHA-256 σώματος",
  };
  const husd = view.display.title === "Send HUSD" && view.kind === "native_asset" && view.network_mode === "mainnet";

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true">
      <div className="modal card prepared-confirm">
        {/*
          Which wallet is being asked to sign.
          This overlay covers the sidebar switcher and the top bar, the only two
          places that name the wallet space, so without this line a confirmation
          for money leaving My Wallet is indistinguishable from one in the Agent
          Wallet. It is a constant because this component is mounted only by the
          personal app; the Agent Wallet approves on its own branded screens.
        */}
        <span className="modal-space-label">{tr("My Wallet", "Το πορτοφόλι μου")}</span>
        <h3>{husd ? tr(view.display.title, "Αποστολή HUSD") : view.display.title}</h3>
        <p>{view.display.summary}</p>

        <dl className="prepared-confirm-fields">
          {view.display.fields.map((field) => (
            <div key={`${field.label}:${field.value}`}>
              <dt className="muted">{husd ? tr(field.label, labels[field.label] ?? field.label) : field.label}</dt>
              <dd className="mono">{field.value}</dd>
            </div>
          ))}
        </dl>

        <p className="muted small">
          {view.webauthn_required
            ? tr("Your security key must approve this exact operation next.", "Το κλειδί ασφαλείας σου πρέπει να εγκρίνει ακριβώς αυτή την ενέργεια.")
            : tr("Your device must approve this exact operation next.", "Η συσκευή σου πρέπει να εγκρίνει ακριβώς αυτή την ενέργεια.")}{" "}
          {tr(`Approval covers only this operation and expires in ${view.expires_in_secs} seconds.`,
            `Η έγκριση αφορά μόνο αυτή την ενέργεια και λήγει σε ${view.expires_in_secs} δευτερόλεπτα.`)}
        </p>
        <p className="muted small mono">{tr("Digest", "Αποτύπωμα")} {view.digest.slice(0, 32)}…</p>

        <div className="actions-row">
          <button type="button" onClick={() => pending.resolve(false)}>
            {tr("Cancel", "Ακύρωση")}
          </button>
          <button type="button" className="primary" onClick={() => pending.resolve(true)}>
            {tr("Approve", "Έγκριση")}
          </button>
        </div>
      </div>
    </div>
  );
}
