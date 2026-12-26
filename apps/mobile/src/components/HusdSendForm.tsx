import { useMobileText } from "../mobileText";
import { useRef, useState } from "react";
import { isValidHacashAddress } from "@hacash/wallet-ui";
import { api, type NativeAssetSendPreview } from "../api";
import { formatInvokeError } from "../formatInvokeError";
import { formatHusdAmount, HUSD_SERIAL, parseHusdAmount } from "../husd";
import { maskAddress } from "../privacy";
import HusdIdentity from "./HusdIdentity";
import QrScannerBase from "./QrScannerBase";

type Props = {
  address: string;
  balance: string | null;
  busy: boolean;
  setBusy: (busy: boolean) => void;
  hideBalances: boolean;
  hideAddresses: boolean;
  onConfirm: (preview: NativeAssetSendPreview) => Promise<void>;
  onError: (message: string) => void;
};

// Only a bare address or an address-only URI. Never reinterpret a HAC request as HUSD.
function addressFromQr(raw: string): string | null {
  const value = raw.trim().replace(/^hacash:/i, "");
  return isValidHacashAddress(value) ? value.trim() : null;
}

export default function HusdSendForm({
  address, balance, busy, setBusy, hideBalances, hideAddresses, onConfirm, onError,
}: Props) {
  const tr = useMobileText();
  const [amount, setAmount] = useState("");
  const [recipient, setRecipient] = useState("");
  const [scanOpen, setScanOpen] = useState(false);
  const [preview, setPreview] = useState<NativeAssetSendPreview | null>(null);
  const pending = useRef(false);
  const units = parseHusdAmount(amount);
  const to = recipient.trim();
  const available = balance == null ? "N/A" : formatHusdAmount(balance);
  const invalid = amount !== "" && units === null;
  const tooMuch = !hideBalances && units !== null && balance !== null && BigInt(units) > BigInt(balance);
  const validRecipient = isValidHacashAddress(to) && to !== address;
  const canSend = !busy && !scanOpen && validRecipient && !!units && balance !== null && !tooMuch;

  function report(error: unknown) {
    const message = formatInvokeError(error);
    if (message.includes("Insufficient HIP-20")) onError(tr("Insufficient HUSD. Refresh the wallet balance.", "Ανεπαρκές υπόλοιπο HUSD. Ανανέωσε το υπόλοιπο του πορτοφολιού."));
    else if (message.includes("Insufficient HAC")) onError(tr("Insufficient HAC for the network fee.", "Δεν υπάρχουν αρκετά HAC για το τέλος δικτύου."));
    else if (message.includes("HUSD metadata unavailable")) onError(tr(message, "Τα μεταδεδομένα του HUSD λείπουν ή δεν αντιστοιχούν στο στοιχείο #1027 του κύριου δικτύου."));
    else if (message.includes("Operation cancelled.")) onError(tr(message, "Η διαδικασία ακυρώθηκε. Δεν υπογράφηκε συναλλαγή."));
    else onError(message);
  }

  async function review() {
    if (pending.current || !canSend || !units) return;
    pending.current = true;
    setBusy(true);
    try {
      const next = await api.previewSendNativeAsset(to, HUSD_SERIAL, units);
      if (next.from !== address || next.to !== to || next.serial !== HUSD_SERIAL || next.amount !== units) {
        throw new Error(tr("The preview differs from this HUSD payment. Refresh your wallet and try again.", "Η προεπισκόπηση διαφέρει από την πληρωμή HUSD. Ανανέωσε το πορτοφόλι και δοκίμασε ξανά."));
      }
      setPreview(next);
    } catch (error) {
      report(error);
    } finally {
      pending.current = false;
      setBusy(false);
    }
  }

  async function submit() {
    if (pending.current || !canSend || !preview?.hip23.ok || preview.amount !== units || preview.to !== to) return;
    pending.current = true;
    setBusy(true);
    try {
      await onConfirm(preview);
      setAmount("");
      setRecipient("");
    } catch (error) {
      report(error);
    } finally {
      setPreview(null);
      pending.current = false;
      setBusy(false);
    }
  }

  if (preview) {
    return (
      <section className="mobile-husd-review">
        <HusdIdentity />
        <h3>{tr("Review HUSD transfer", "Έλεγχος μεταφοράς HUSD")}</h3>
        <dl>
          <dt>{tr("Recipient receives", "Ποσό παραλήπτη")}</dt><dd>{formatHusdAmount(preview.amount)} HUSD</dd>
          <dt>{tr("Network fee", "Τέλος δικτύου")}</dt><dd>{preview.fee_wire} HAC</dd>
          <dt>{tr("Network", "Δίκτυο")}</dt><dd>{tr("Hacash mainnet", "Κύριο δίκτυο Hacash")}</dd>
          <dt>{tr("From", "Από")}</dt><dd><code>{maskAddress(preview.from, hideAddresses)}</code></dd>
          <dt>{tr("To", "Προς")}</dt><dd><code>{maskAddress(preview.to, hideAddresses)}</code></dd>
        </dl>
        {hideAddresses && <p className="mobile-husd-note">{tr("The approval screen will show the full recipient address for verification.", "Στην οθόνη έγκρισης θα εμφανιστεί ολόκληρη η διεύθυνση παραλήπτη για επαλήθευση.")}</p>}
        {preview.hip23.warnings.map((message) => <p key={message} className="mobile-husd-note">{message}</p>)}
        {preview.hip23.errors.map((message) => <p key={message} role="alert" className="error">{message}</p>)}
        <button type="button" className="primary" disabled={!canSend || !preview.hip23.ok}
          onClick={() => void submit()}>
          {busy ? tr("Awaiting confirmation…", "Αναμονή επιβεβαίωσης…") : tr("Continue to approval", "Συνέχεια για έγκριση")}
        </button>
        <button type="button" disabled={busy} onClick={() => setPreview(null)}>{tr("Edit payment", "Επεξεργασία πληρωμής")}</button>
      </section>
    );
  }

  return (
    <section className="mobile-husd-form">
      <HusdIdentity />
      <p className="muted small">{tr("Hacash mainnet only. Keep HAC in this wallet for the network fee.", "Μόνο στο κύριο δίκτυο Hacash. Κράτησε HAC για το τέλος δικτύου.")}</p>
      <label htmlFor="husd-amount" className="label">{tr("Amount in HUSD", "Ποσό σε HUSD")}</label>
      <div className="mobile-husd-input">
        <input
          id="husd-amount" inputMode="decimal" autoComplete="off" value={amount} disabled={busy}
          placeholder="12.50" aria-describedby="husd-amount-help" aria-invalid={invalid || tooMuch}
          onChange={(event) => setAmount(event.target.value)}
        />
        {!hideBalances && balance && balance !== "0" && (
          <button type="button" onClick={() => setAmount(available)} disabled={busy}>{tr("Max", "Όλα")}</button>
        )}
      </div>
      <p id="husd-amount-help" className="muted small">
        {tr("Use a decimal dot or comma and up to 6 places. Omit thousands separators.", "Χρησιμοποίησε τελεία ή κόμμα και έως 6 δεκαδικά ψηφία, χωρίς διαχωριστικά χιλιάδων.")}
      </p>
      {invalid && <p className="error" role="alert">{tr("Enter a positive HUSD amount, such as 12.50 or 0,000001.", "Συμπλήρωσε θετικό ποσό HUSD, π.χ. 12,50 ή 0,000001.")}</p>}
      {!hideBalances && balance !== null && <p className="mobile-husd-available">{tr("Available", "Διαθέσιμο")} · {available} HUSD</p>}
      {balance === null && <p className="mobile-husd-note">{tr("HUSD balance unavailable. Refresh Home before sending.", "Το υπόλοιπο HUSD δεν είναι διαθέσιμο. Ανανέωσε την αρχική οθόνη πριν στείλεις.")}</p>}
      {tooMuch && <p role="alert" className="error">{tr("Insufficient HUSD.", "Ανεπαρκές υπόλοιπο HUSD.")}</p>}
      <label htmlFor="husd-recipient" className="label">{tr("Recipient Hacash address", "Διεύθυνση Hacash παραλήπτη")}</label>
      <input
        id="husd-recipient" value={recipient} placeholder="1ABC…" autoCapitalize="none"
        autoComplete="off" autoCorrect="off" spellCheck={false} disabled={busy}
        onChange={(event) => setRecipient(event.target.value)}
      />
      {to && !validRecipient && <p className="error" role="alert">
        {to === address ? tr("Choose an address other than your own.", "Επίλεξε διαφορετική διεύθυνση από τη δική σου.") : tr("Enter a Hacash address.", "Συμπλήρωσε μια διεύθυνση Hacash.")}
      </p>}
      <button type="button" disabled={busy} aria-expanded={scanOpen} onClick={() => setScanOpen(!scanOpen)}>
        {scanOpen ? tr("Close scanner", "Κλείσιμο σαρωτή") : tr("Scan address QR", "Σάρωση διεύθυνσης QR")}
      </button>
      {scanOpen && (
        <QrScannerBase
          mountId="mobile-husd-qr-reader"
          disabled={busy}
          pastePlaceholder={tr("Paste Hacash address", "Επικόλληση διεύθυνσης Hacash")}
          pasteButtonLabel={tr("Use address", "Χρήση διεύθυνσης")}
          validate={addressFromQr}
          invalidMessage={tr("Use a Hacash address QR without an amount or other parameters.", "Χρησιμοποίησε QR διεύθυνσης Hacash χωρίς ποσό ή άλλες παραμέτρους.")}
          onError={onError}
          onDetected={(next) => {
            setRecipient(next);
            setScanOpen(false);
          }}
        />
      )}
      <button type="button" className="primary" disabled={!canSend} onClick={() => void review()}>
        {tr("Preview HUSD transfer", "Προεπισκόπηση μεταφοράς HUSD")}
      </button>
      <p className="muted small">{tr("Your device will ask for biometric confirmation after review.", "Μετά τον έλεγχο θα ζητηθεί βιομετρική επιβεβαίωση στη συσκευή σου.")}</p>
    </section>
  );
}
