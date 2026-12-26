import { useDesktopText } from "../desktopCopy";
import { useCallback, useEffect, useRef, useState } from "react";
import { Html5Qrcode } from "html5-qrcode";
import { isValidHacashAddress, parsePaymentQr, type PaymentQrPayload } from "../paymentQr";

type Props = {
  mountId?: string;
  onDetected: (payload: PaymentQrPayload) => void;
  onError: (message: string) => void;
  disabled?: boolean;
  addressOnly?: boolean;
};

export default function PaymentQrScanner({
  mountId = "payment-qr-reader",
  onDetected,
  onError,
  disabled = false,
  addressOnly = false,
}: Props) {
  const tr = useDesktopText();
  const [scanning, setScanning] = useState(false);
  const [pasteInput, setPasteInput] = useState("");
  const scannerRef = useRef<Html5Qrcode | null>(null);
  const handledRef = useRef(false);

  const stopScanner = useCallback(async () => {
    if (!scannerRef.current) return;
    try {
      await scannerRef.current.stop();
    } catch {
      /* already stopped */
    }
    scannerRef.current.clear();
    scannerRef.current = null;
    setScanning(false);
  }, []);

  useEffect(() => {
    return () => {
      void stopScanner();
    };
  }, [stopScanner]);

  function ingest(text: string) {
    if (handledRef.current) return;
    if (addressOnly && !isValidHacashAddress(text.replace(/^hacash:/i, ""))) {
      onError(tr("Use a Hacash address QR without a payment amount or other parameters.", "Χρησιμοποίησε QR διεύθυνσης Hacash χωρίς ποσό πληρωμής ή άλλες παραμέτρους."));
      return;
    }
    const payload = parsePaymentQr(text);
    if (!payload) {
      onError(tr("Not a Hacash payment QR. expected address or hacash:… URI.", "Μη έγκυρο QR πληρωμής Hacash. Χρειάζεται διεύθυνση ή URI hacash:…"));
      return;
    }
    handledRef.current = true;
    void stopScanner().finally(() => onDetected(payload));
  }

  async function toggleScanner() {
    if (disabled) return;
    handledRef.current = false;
    if (scanning) {
      await stopScanner();
      return;
    }
    const scanner = new Html5Qrcode(mountId);
    scannerRef.current = scanner;
    setScanning(true);
    try {
      await scanner.start(
        { facingMode: "environment" },
        { fps: 8, qrbox: { width: 240, height: 240 } },
        (decoded) => ingest(decoded),
        () => undefined,
      );
    } catch (e) {
      setScanning(false);
      scannerRef.current = null;
      onError(tr(`Camera unavailable: ${e}`, `Μη διαθέσιμη κάμερα · ${e}`));
    }
  }

  function handlePaste() {
    handledRef.current = false;
    ingest(pasteInput);
    setPasteInput("");
  }

  return (
    <div className="payment-qr-scanner">
      <div className="actions-row">
        <button type="button" disabled={disabled} onClick={() => void toggleScanner()}>
          {scanning ? tr("Stop camera", "Διακοπή κάμερας") : tr("Open camera scanner", "Άνοιγμα κάμερας")}
        </button>
      </div>
      <div id={mountId} className={`qr-reader ${scanning ? "active" : ""}`} />
      <label className="muted small-note">{addressOnly ? tr("Or paste a Hacash address", "Ή επικόλλησε διεύθυνση Hacash") : tr("Or paste payment URI / address", "Ή επικόλλησε URI πληρωμής ή διεύθυνση")}</label>
      <textarea
        value={pasteInput}
        onChange={(e) => setPasteInput(e.target.value)}
        placeholder={addressOnly ? "1ABC…" : "hacash:1ABC…?amount=10"}
        rows={2}
        disabled={disabled}
      />
      <button type="button" disabled={disabled || !pasteInput.trim()} onClick={handlePaste}>
        {tr("Use pasted code", "Χρήση κωδικού")}
      </button>
    </div>
  );
}
