import { useDesktopText } from "../desktopCopy";
import { useEffect, useState } from "react";
import QRCode from "qrcode";
import { encodePaymentUri } from "../paymentQr";

type Props = {
  address: string;
  amountMei?: number;
  label?: string;
  hideAddress?: boolean;
  caption?: string;
  /** Raw address, without a HAC payment URI or amount. */
  addressOnly?: boolean;
};

export default function PaymentQrDisplay({
  address,
  amountMei,
  label,
  hideAddress = false,
  caption,
  addressOnly = false,
}: Props) {
  const tr = useDesktopText();
  const [dataUrl, setDataUrl] = useState<string | null>(null);
  const [uri, setUri] = useState("");

  useEffect(() => {
    if (!address || hideAddress) {
      setDataUrl(null);
      setUri("");
      return;
    }
    let cancelled = false;
    const paymentUri = addressOnly ? address : encodePaymentUri(address, amountMei, label);
    setUri(paymentUri);
    QRCode.toDataURL(paymentUri, { errorCorrectionLevel: "M", margin: 1, width: 280 })
      .then((url) => {
        if (!cancelled) setDataUrl(url);
      })
      .catch(() => {
        if (!cancelled) setDataUrl(null);
      });
    return () => {
      cancelled = true;
    };
  }, [address, amountMei, label, hideAddress, addressOnly]);

  if (hideAddress) {
    return (
      <p className="muted">{tr("Enable address visibility in Privacy to show a receive QR code.", "Ενεργοποίησε την προβολή διευθύνσεων στο Απόρρητο για να εμφανιστεί ο κωδικός QR λήψης.")}</p>
    );
  }
  if (!dataUrl) return null;

  return (
    <div className="payment-qr-block">
      <div className="qr-card">
        <img src={dataUrl} alt={addressOnly ? tr("Hacash address QR code", "Κωδικός QR διεύθυνσης Hacash") : tr("Hacash payment QR code", "Κωδικός QR πληρωμής Hacash")} width={220} height={220} />
        <span className="muted small-note">
          {caption ?? (amountMei != null && amountMei > 0
            ? tr(`Request ${amountMei} HAC`, `Αίτημα για ${amountMei} HAC`)
            : tr("Address only. any amount", "Μόνο διεύθυνση, οποιοδήποτε ποσό"))}
        </span>
      </div>
      {!addressOnly && (
        <>
          <p className="muted small-note qr-uri-hint">
            {tr("Scan with Send → Scan QR, or any Hacash wallet.", "Σάρωσε από την Αποστολή → Σάρωση QR ή με οποιοδήποτε πορτοφόλι Hacash.")}
          </p>
          <code className="qr-uri-text">{uri}</code>
        </>
      )}
    </div>
  );
}
