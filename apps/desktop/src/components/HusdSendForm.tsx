import { useState } from "react";
import { api, type NativeAssetSendPreview } from "../api";
import { formatInvokeError } from "../formatInvokeError";
import { formatHusdAmount, HUSD_SERIAL, parseHusdAmount } from "../husd";
import { maskAddress } from "../privacy";
import HusdIdentity from "./HusdIdentity";
import PaymentQrScanner from "./PaymentQrScanner";

type Props = {
  address: string;
  balance: string | null;
  busy: boolean;
  blocked: boolean;
  setBusy: (busy: boolean) => void;
  hideBalances: boolean;
  hideAddresses: boolean;
  onConfirm: (preview: NativeAssetSendPreview) => Promise<void>;
  onError: (message: string) => void;
};

export default function HusdSendForm({
  address, balance, busy, blocked, setBusy, hideBalances, hideAddresses, onConfirm, onError,
}: Props) {
  const [amount, setAmount] = useState("");
  const [recipient, setRecipient] = useState("");
  const [scanOpen, setScanOpen] = useState(false);
  const [preview, setPreview] = useState<NativeAssetSendPreview | null>(null);
  const units = parseHusdAmount(amount);
  const to = recipient.trim();
  const available = balance == null ? "N/A" : formatHusdAmount(balance);
  const tooMuch = !hideBalances && units !== null && balance !== null && BigInt(units) > BigInt(balance);
  const invalid = amount !== "" && units === null;
  const canSend = !blocked && !busy && !scanOpen && !!to && !!units && balance !== null && !tooMuch;

  function report(error: unknown) {
    const message = formatInvokeError(error);
    // Core balance errors also contain the raw atomic balance.
    if (message.includes("Insufficient HIP-20")) onError("Insufficient HUSD. Refresh the wallet balance.");
    else if (message.includes("Insufficient HAC")) onError("Insufficient HAC for the network fee.");
    else onError(message);
  }

  async function review() {
    if (!canSend || !units) return;
    setBusy(true);
    try {
      const next = await api.previewSendNativeAsset(to, HUSD_SERIAL, units);
      if (next.from !== address || next.to !== to || next.serial !== HUSD_SERIAL || next.amount !== units) {
        throw new Error("The preview differs from this HUSD payment. Refresh your wallet and try again.");
      }
      setPreview(next);
    } catch (error) {
      report(error);
    } finally {
      setBusy(false);
    }
  }

  async function submit() {
    if (!canSend || !preview?.hip23.ok || preview.amount !== units || preview.to !== to) return;
    setBusy(true);
    try {
      await onConfirm(preview);
      setAmount("");
      setRecipient("");
    } catch (error) {
      report(error);
    } finally {
      setPreview(null);
      setBusy(false);
    }
  }

  return (
    <div className="send-asset-panel husd-send">
      <HusdIdentity />
      <p className="muted small-note">Hacash mainnet only. Keep HAC for fees and set up Windows Hello or a security key before sending.</p>
      <label htmlFor="husd-amount">Amount in HUSD</label>
      <input
        id="husd-amount" className="husd-amount" inputMode="decimal" autoComplete="off"
        value={amount} disabled={busy} placeholder="12.50" aria-describedby="husd-amount-help"
        aria-invalid={invalid || tooMuch}
        onChange={(event) => {
          setAmount(event.target.value);
          setPreview(null);
        }}
      />
      <p id="husd-amount-help" className="muted small-note">
        Use a dot or comma for decimals, up to 6 places. Omit thousands separators.
      </p>
      {invalid && <p className="alert" role="alert">Enter a positive HUSD amount, such as 12.50 or 0,000001.</p>}
      {!hideBalances && (
        <p className="muted small-note">
          Available · {available} HUSD{" "}
          {balance && balance !== "0" && (
            <button type="button" className="linkish" disabled={busy} onClick={() => {
              setAmount(available);
              setPreview(null);
            }}>Use max</button>
          )}
        </p>
      )}
      {balance === null && <p className="warn-box">HUSD balance unavailable. Refresh before sending.</p>}
      {tooMuch && <p role="alert" className="alert">Insufficient HUSD.</p>}
      <label htmlFor="husd-recipient">Recipient Hacash address</label>
      <input
        id="husd-recipient" value={recipient} placeholder="1ABC…" autoCapitalize="none"
        autoComplete="off" autoCorrect="off" spellCheck={false} disabled={busy}
        onChange={(event) => {
          setRecipient(event.target.value);
          setPreview(null);
        }}
      />
      <button type="button" className="collapse-toggle" disabled={busy} aria-expanded={scanOpen}
        onClick={() => {
          setScanOpen(!scanOpen);
          setPreview(null);
        }}>
        {scanOpen ? "Close scanner" : "Scan address QR"}
      </button>
      {scanOpen && (
        <PaymentQrScanner
          addressOnly
          disabled={busy}
          onDetected={(payload) => {
            setRecipient(payload.address);
            setPreview(null);
            setScanOpen(false);
          }}
          onError={onError}
        />
      )}
      {!preview ? (
        <button type="button" className="primary" disabled={!canSend} onClick={() => void review()}>
          Preview HUSD transfer
        </button>
      ) : (
        <div className="preview-card">
          <h3>Review HUSD transfer</h3>
          <p>Recipient receives <strong>{formatHusdAmount(preview.amount)} HUSD</strong> · #{HUSD_SERIAL}</p>
          <p>To <code>{maskAddress(preview.to, hideAddresses)}</code></p>
          <p>From <code>{maskAddress(preview.from, hideAddresses)}</code></p>
          <p>Network fee <strong>{preview.fee_wire} HAC</strong></p>
          {preview.hip23.warnings.map((message) => <p key={message} className="warn-box">{message}</p>)}
          {preview.hip23.errors.map((message) => <p key={message} role="alert" className="alert">{message}</p>)}
          <button type="button" className="primary" disabled={!canSend || !preview.hip23.ok}
            onClick={() => void submit()}>
            {busy ? "Sending…" : "Confirm and send HUSD"}
          </button>
        </div>
      )}
    </div>
  );
}
