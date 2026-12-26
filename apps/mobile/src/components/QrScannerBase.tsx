import { useCallback, useEffect, useRef, useState } from "react";
import { Html5Qrcode } from "html5-qrcode/esm/index.js";
import { expectSystemDialog } from "../utils/systemDialogGuard";

type ActiveScanner = { reader: Html5Qrcode; started?: Promise<unknown> };

type Props<T> = {
  mountId: string;
  pastePlaceholder: string;
  pasteButtonLabel: string;
  validate: (decoded: string) => T | null;
  invalidMessage: string;
  onDetected: (result: T) => void;
  onError: (message: string) => void;
  disabled?: boolean;
  qrboxSize?: number;
  primaryCameraButton?: boolean;
};

export default function QrScannerBase<T>({
  mountId,
  pastePlaceholder,
  pasteButtonLabel,
  validate,
  invalidMessage,
  onDetected,
  onError,
  disabled = false,
  qrboxSize = 220,
  primaryCameraButton = false,
}: Props<T>) {
  const [scanning, setScanning] = useState(false);
  const [pasteInput, setPasteInput] = useState("");
  const scannerRef = useRef<ActiveScanner | null>(null);
  const handledRef = useRef(false);

  const stopScanner = useCallback(async () => {
    const active = scannerRef.current;
    if (!active) return;
    // Detection can immediately unmount the HUSD form's scanner. Release it
    // once, including when Android's camera permission prompt is still open.
    scannerRef.current = null;
    try {
      await active.started;
      await active.reader.stop();
    } catch {
      /* permission denied or already stopped */
    }
    if (scannerRef.current) return;
    try { active.reader.clear(); } catch { /* the camera element was removed */ }
    setScanning(false);
  }, []);

  useEffect(() => {
    return () => {
      void stopScanner();
    };
  }, [stopScanner]);

  const ingestDecoded = useCallback(
    (decoded: string) => {
      const result = validate(decoded);
      if (!result) {
        onError(invalidMessage);
        return false;
      }
      onDetected(result);
      return true;
    },
    [invalidMessage, onDetected, onError, validate],
  );

  const startScanner = useCallback(async () => {
    if (disabled || scannerRef.current) return;
    // Starting the camera can raise the Android permission dialog, which runs as a
    // separate activity and makes the WebView look backgrounded. Tell the background
    // lock that this one is expected, so it conceals without locking the wallet and
    // dropping the user on the unlock screen mid-scan.
    expectSystemDialog();
    handledRef.current = false;
    const scanner: ActiveScanner = { reader: new Html5Qrcode(mountId) };
    scannerRef.current = scanner;
    setScanning(true);
    try {
      scanner.started = scanner.reader.start(
        { facingMode: "environment" },
        { fps: 10, qrbox: { width: qrboxSize, height: qrboxSize } },
        (decoded) => {
          if (scannerRef.current !== scanner || handledRef.current) return;
          if (!ingestDecoded(decoded)) return;
          handledRef.current = true;
          void stopScanner();
        },
        () => undefined,
      );
      await scanner.started;
    } catch (e) {
      if (scannerRef.current !== scanner) return;
      setScanning(false);
      scannerRef.current = null;
      onError(`Camera unavailable: ${e}`);
    }
  }, [disabled, ingestDecoded, mountId, onError, qrboxSize, stopScanner]);


  function ingestPaste() {
    handledRef.current = false;
    if (!ingestDecoded(pasteInput)) return;
    void stopScanner();
    setPasteInput("");
  }

  return (
    <div className="qr-scanner">
      <div id={mountId} className={`qr-reader ${scanning ? "active" : ""}`} />
      {!scanning && (
        <button
          type="button"
          className={primaryCameraButton ? "primary" : undefined}
          disabled={disabled}
          onClick={() => void startScanner()}
        >
          Open camera
        </button>
      )}
      {scanning && (
        <button type="button" disabled={disabled} onClick={() => void stopScanner()}>
          Stop camera
        </button>
      )}
      <input
        placeholder={pastePlaceholder}
        value={pasteInput}
        onChange={(e) => setPasteInput(e.target.value)}
        disabled={disabled}
      />
      <button type="button" disabled={disabled || !pasteInput.trim()} onClick={ingestPaste}>
        {pasteButtonLabel}
      </button>
    </div>
  );
}
