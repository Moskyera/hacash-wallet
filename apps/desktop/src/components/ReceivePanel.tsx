import { useEffect, useState } from "react";
import HacdDiamondVisual from "./HacdDiamondVisual";
import BtcNetworkNotice from "./BtcNetworkNotice";
import PaymentQrDisplay from "./PaymentQrDisplay";
import type { WalletStatus } from "../api";
import { HUSD_SERIAL } from "../husd";
import HusdIdentity from "./HusdIdentity";
import { encodePaymentUri } from "../paymentQr";
import { copyWithPrivacyClear, maskAddress } from "../privacy";
import {
  isValidHacdName,
  normalizeHacdName,
  type PaymentAsset,
} from "@hacash/wallet-ui";
import {
  loadWalletHacdName,
  saveWalletHacdName,
} from "../utils/receivePrefs";

import type { WalletAsset } from "../screens/types";
import { useDesktopText } from "../desktopCopy";

type Props = {
  initialAsset?: WalletAsset;
  address?: string | null;
  networkMode?: WalletStatus["network_mode"];
  ownedHacdNames?: string[];
  receiveAmount: string;
  setReceiveAmount: (v: string) => void;
  hideAddresses: boolean;
  clipboardSecs: number;
  busy: boolean;
  onCopyAddress: () => void;
  onNotify: (msg: string, kind: "success" | "info" | "error") => void;
};

export default function ReceivePanel({
  initialAsset = "HAC",
  address,
  networkMode,
  ownedHacdNames = [],
  receiveAmount,
  setReceiveAmount,
  hideAddresses,
  clipboardSecs,
  busy,
  onCopyAddress,
  onNotify,
}: Props) {
  const tr = useDesktopText();
  const [asset, setAsset] = useState<PaymentAsset | "HUSD">(
    initialAsset === "HUSD" && networkMode !== "mainnet" ? "HAC" : initialAsset,
  );
  const [hacdName, setHacdName] = useState(() => {
    const saved = loadWalletHacdName();
    return saved || ownedHacdNames[0] || "";
  });
  const [hacdDisplay, setHacdDisplay] = useState<"name" | "visual">("visual");

  useEffect(() => {
    if (isValidHacdName(hacdName)) saveWalletHacdName(hacdName);
  }, [hacdName]);

  const hacdNorm = normalizeHacdName(hacdName);

  async function copyHacd() {
    if (!isValidHacdName(hacdNorm)) {
      onNotify("Enter a valid HACD name (4 to 6 letters).", "error");
      return;
    }
    await copyWithPrivacyClear(`hacd:${hacdNorm}`, clipboardSecs);
    onNotify("HACD receive code copied.", "success");
  }

  async function copyBtc() {
    if (!address) {
      onNotify("Hacash receive address is unavailable.", "error");
      return;
    }
    await copyWithPrivacyClear(address, clipboardSecs);
    onNotify("Hacash address for BTC copied.", "success");
  }

  async function shareHacLink() {
    if (!address) return;
    const amount =
      receiveAmount && Number(receiveAmount) > 0 ? Number(receiveAmount) : undefined;
    const uri = encodePaymentUri(address, amount);
    try {
      if (navigator.share) {
        await navigator.share({ title: "Hacash payment", text: uri, url: uri });
        onNotify("Shared.", "success");
      } else {
        await copyWithPrivacyClear(uri, clipboardSecs);
        onNotify("Payment link copied.", "success");
      }
    } catch (e) {
      if ((e as Error).name !== "AbortError") {
        onNotify(String(e), "error");
      }
    }
  }

  return (
    <>
      <div className="display-toggle send-asset-toggle">
        <button
          type="button"
          className={asset === "HAC" ? "selected" : ""}
          onClick={() => setAsset("HAC")}
        >
          HAC
        </button>
        <button
          type="button"
          className={asset === "HACD" ? "selected" : ""}
          onClick={() => setAsset("HACD")}
        >
          HACD
        </button>
        {networkMode === "mainnet" && (
          <button
            type="button"
            className={asset === "HUSD" ? "selected" : ""}
            aria-pressed={asset === "HUSD"}
            onClick={() => setAsset("HUSD")}
          >
            HUSD
          </button>
        )}
        <button
          type="button"
          className={asset === "BTC" ? "selected" : ""}
          onClick={() => setAsset("BTC")}
        >
          BTC
        </button>
        <button
          type="button"
          className={asset === "HIP20" ? "selected" : ""}
          onClick={() => setAsset("HIP20")}
        >
          HIP-20
        </button>
      </div>
      {asset === "HAC" && (
        <div className="send-section">
          <p className="muted">
            Show your QR code for quick payments. Fast Pay and on-chain both credit the same
            address.
          </p>
          <label>Requested amount (optional, HAC)</label>
          <input
            value={receiveAmount}
            onChange={(e) => setReceiveAmount(e.target.value)}
            placeholder="Leave empty for any amount"
            type="number"
            min="0"
            step="0.001"
          />
          {address && (
            <PaymentQrDisplay
              address={address}
              amountMei={
                receiveAmount && Number(receiveAmount) > 0 ? Number(receiveAmount) : undefined
              }
              hideAddress={hideAddresses}
            />
          )}
          <div className="address-box">
            <code>{maskAddress(address, hideAddresses)}</code>
          </div>
          {address && !hideAddresses && (
            <div className="actions-row">
              <button type="button" disabled={busy} onClick={onCopyAddress}>
                Copy address
              </button>
              <button type="button" className="primary" disabled={busy} onClick={() => void shareHacLink()}>
                Share link
              </button>
            </div>
          )}
        </div>
      )}

      {asset === "HACD" && (
        <div className="send-section">
          <div className="display-toggle">
            <button
              type="button"
              className={hacdDisplay === "name" ? "selected" : ""}
              onClick={() => setHacdDisplay("name")}
            >
              Name
            </button>
            <button
              type="button"
              className={hacdDisplay === "visual" ? "selected" : ""}
              onClick={() => setHacdDisplay("visual")}
            >
              Metadata card
            </button>
          </div>
          <label>Your HACD name</label>
          {ownedHacdNames.length > 0 && (
            <div className="chip-row">
              {ownedHacdNames.slice(0, 12).map((name) => (
                <button
                  key={name}
                  type="button"
                  className={`chip ${hacdNorm === name ? "selected" : ""}`}
                  onClick={() => setHacdName(name)}
                >
                  {name}
                </button>
              ))}
            </div>
          )}
          <input
            placeholder="e.g. WTUYUI"
            value={hacdName}
            onChange={(e) => setHacdName(e.target.value.toUpperCase())}
            maxLength={6}
          />
          {hacdDisplay === "visual" ? (
            <HacdDiamondVisual name={hacdNorm} />
          ) : (
            <p className="receive-name-only">
              <strong>{hacdNorm || "NAME"}</strong>
            </p>
          )}
          <p className="muted small-note">
            Share the name or <code>hacd:{hacdNorm || "NAME"}</code>. The metadata card is
            loaded from the configured Hacash node.
          </p>
          <button
            type="button"
            className="primary"
            disabled={!isValidHacdName(hacdNorm)}
            onClick={() => void copyHacd()}
          >
            Copy HACD code
          </button>
        </div>
      )}

      {asset === "BTC" && (
        <div className="send-section">
          <BtcNetworkNotice onNotify={onNotify} />
          <label>Your Hacash receive address</label>
          {address && (
            <PaymentQrDisplay
              address={address}
              hideAddress={hideAddresses}
              caption="Hacash address for BTC on Hacash"
            />
          )}
          <div className="address-box">
            <code>{maskAddress(address, hideAddresses)}</code>
          </div>
          <p className="muted small-note">
            This address receives BTC already circulating on Hacash. It is not a Bitcoin L1
            deposit address.
          </p>
          {address && !hideAddresses && (
            <button
              type="button"
              className="primary"
              disabled={busy}
              onClick={() => void copyBtc()}
            >
              Copy Hacash address for BTC
            </button>
          )}
        </div>
      )}
      {asset === "HUSD" && networkMode === "mainnet" && (
        <div className="send-section husd-receive">
          <HusdIdentity />
          <p>{tr(`Ask the sender to select HUSD #${HUSD_SERIAL} on Hacash mainnet before scanning.`,
            `Ζήτησε από τον αποστολέα να επιλέξει HUSD #${HUSD_SERIAL} στο κύριο δίκτυο Hacash πριν από τη σάρωση.`)}</p>
          <p className="muted small-note">
            {tr("This QR contains only your Hacash address. Transfers from other networks require a bridge.", "Ο κωδικός QR περιέχει μόνο τη διεύθυνση Hacash. Για μεταφορές από άλλα δίκτυα απαιτείται γέφυρα.")}
          </p>
          {address && (
            <PaymentQrDisplay
              key={address}
              address={address}
              addressOnly
              hideAddress={hideAddresses}
              caption={tr("Hacash mainnet address", "Διεύθυνση κύριου δικτύου Hacash")}
            />
          )}
          <div className="address-box">
            <code>{maskAddress(address, hideAddresses)}</code>
          </div>
          {address && !hideAddresses && (
            <button type="button" className="primary" disabled={busy} onClick={onCopyAddress}>
              {tr("Copy Hacash address", "Αντιγραφή διεύθυνσης Hacash")}
            </button>
          )}
        </div>
      )}
      {asset === "HIP20" && (
        <div className="send-section">
          <div className="info-box">
            <strong>Receive HIP-20 native assets</strong>
            <p>
              Share this Hacash address and tell the sender the exact asset serial. Asset names and
              tickers are display metadata; the serial is the canonical identity.
            </p>
          </div>
          {address && (
            <PaymentQrDisplay
              address={address}
              hideAddress={hideAddresses}
              caption="Hacash address for HIP-20 native assets"
            />
          )}
          <div className="address-box">
            <code>{maskAddress(address, hideAddresses)}</code>
          </div>
          {address && !hideAddresses && (
            <button type="button" className="primary" disabled={busy} onClick={onCopyAddress}>
              {tr("Copy Hacash address", "Αντιγραφή διεύθυνσης Hacash")}
            </button>
          )}
        </div>
      )}
    </>
  );
}
