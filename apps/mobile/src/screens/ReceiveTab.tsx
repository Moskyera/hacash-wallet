import { useMobileText } from "../mobileText";
import { useEffect, useState } from "react";
import AssetSelector, { type MobilePaymentAsset } from "../components/AssetSelector";
import HusdIdentity from "../components/HusdIdentity";
import { HUSD_SERIAL } from "../husd";
import BtcNetworkNotice from "../components/BtcNetworkNotice";
import HacdDiamondVisual from "../components/HacdDiamondVisual";
import PaymentQrDisplay from "../components/PaymentQrDisplay";
import { copyAndReport, maskAddress } from "../privacy";
import {
  isValidHacdName,
  normalizeHacdName,
} from "@hacash/wallet-ui";
import { loadWalletHacdName, saveWalletHacdName } from "../utils/hacdName";

type Props = {
  mainnet: boolean;
  asset: MobilePaymentAsset;
  setAsset: (asset: MobilePaymentAsset) => void;
  address?: string | null;
  ownedHacdNames?: string[];
  receiveAmount: string;
  setReceiveAmount: (value: string) => void;
  hideAddresses: boolean;
  clipboardSecs: number;
  onCopyAddress: () => void;
  onShare: () => void;
  onToast: (message: string, kind: "success" | "info" | "error") => void;
};

export default function ReceiveTab({
  mainnet,
  asset,
  setAsset,
  address,
  ownedHacdNames = [],
  receiveAmount,
  setReceiveAmount,
  hideAddresses,
  clipboardSecs,
  onCopyAddress,
  onShare,
  onToast,
}: Props) {
  const tr = useMobileText();
  const [hacdName, setHacdName] = useState(() => loadWalletHacdName() || ownedHacdNames[0] || "");
  const [hacdDisplay, setHacdDisplay] = useState<"name" | "visual">("visual");

  useEffect(() => {
    if (isValidHacdName(hacdName)) saveWalletHacdName(hacdName);
  }, [hacdName]);

  const hacdNorm = normalizeHacdName(hacdName);

  const copyHacd = async () => {
    if (!isValidHacdName(hacdNorm)) {
      onToast("Enter a valid HACD name (4 to 6 letters).", "error");
      return;
    }
    // Was: await + unconditional success toast, fired as `void copyHacd()`.
    // A rejected clipboard write went nowhere at all.
    await copyAndReport(
      `hacd:${hacdNorm}`,
      clipboardSecs,
      onToast,
      "HACD receive code copied.",
    );
  };

  const copyBtc = async () => {
    if (!address) {
      onToast("Hacash receive address is unavailable.", "error");
      return;
    }
    await copyAndReport(address, clipboardSecs, onToast, "Hacash address for BTC copied.");
  };

  return (
    <div className="card receive-card">
      <div className="section-heading">
        <div>
          <p className="eyebrow">{tr("Wallet address", "Διεύθυνση πορτοφολιού")}</p>
          <h2>{tr("Receive", "Λήψη")}</h2>
        </div>
      </div>
      <AssetSelector value={asset} mainnet={mainnet} onChange={setAsset} />

      {asset === "HAC" && (
        <section className="receive-section">
          <p className="muted">Share your Hacash address or a payment request.</p>
          <label className="label">Requested amount (optional)</label>
          <input
            type="number"
            min="0"
            step="0.001"
            inputMode="decimal"
            placeholder="Any amount"
            value={receiveAmount}
            onChange={(event) => setReceiveAmount(event.target.value)}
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
          {!hideAddresses && address && (
            <div className="row-btns">
              <button type="button" onClick={() => void onCopyAddress()}>
                Copy address
              </button>
              <button type="button" className="primary" onClick={() => void onShare()}>
                Share link
              </button>
            </div>
          )}
        </section>
      )}

      {asset === "HACD" && (
        <section className="receive-section">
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

          <label className="label">Your HACD name</label>
          {ownedHacdNames.length > 0 && (
            <div className="chip-row" aria-label="Owned HACD">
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
            onChange={(event) => setHacdName(event.target.value.toUpperCase())}
            maxLength={6}
            autoCapitalize="characters"
            spellCheck={false}
          />
          {hacdDisplay === "visual" ? (
            <HacdDiamondVisual name={hacdNorm} />
          ) : (
            <p className="receive-name-only">
              <strong>{hacdNorm || "NAME"}</strong>
            </p>
          )}
          <p className="muted small">
            Share the name or <code>hacd:{hacdNorm || "NAME"}</code>. The metadata card is loaded
            from the configured Hacash node.
          </p>
          <button
            type="button"
            className="primary"
            disabled={!isValidHacdName(hacdNorm)}
            onClick={() => void copyHacd()}
          >
            Copy HACD code
          </button>
        </section>
      )}

      {asset === "BTC" && (
        <section className="receive-section">
          <BtcNetworkNotice onNotify={onToast} />
          <label className="label">Your Hacash receive address</label>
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
          <p className="muted small">
            Receives BTC already circulating on Hacash. This is not a Bitcoin L1 deposit address.
          </p>
          {!hideAddresses && address && (
            <button type="button" className="primary" onClick={() => void copyBtc()}>
              Copy Hacash address for BTC
            </button>
          )}
        </section>
      )}
      {asset === "HUSD" && mainnet && (
        <section className="receive-section husd-receive">
          <HusdIdentity />
          <p>{tr(`Ask the sender to select HUSD #${HUSD_SERIAL} on Hacash mainnet before scanning.`, `Ζήτησε από τον αποστολέα να επιλέξει HUSD #${HUSD_SERIAL} στο κύριο δίκτυο Hacash πριν σαρώσει το QR.`)}</p>
          {address && (
            <PaymentQrDisplay
              key={address}
              address={address}
              addressOnly
              hideAddress={hideAddresses}
              caption={tr("Hacash address only", "Μόνο διεύθυνση Hacash")}
            />
          )}
          <div className="address-box">
            <code>{maskAddress(address, hideAddresses)}</code>
          </div>
          {!hideAddresses && address && (
            <button type="button" className="primary" onClick={onCopyAddress}>
              {tr("Copy Hacash address", "Αντιγραφή διεύθυνσης Hacash")}
            </button>
          )}
          <p className="muted small">{tr("The QR contains no asset or amount. Transfers from other networks require a bridge.", "Το QR δεν περιέχει νόμισμα ή ποσό. Η μεταφορά από άλλο δίκτυο απαιτεί γέφυρα.")}</p>
        </section>
      )}
      {asset === "HIP20" && (
        <section className="receive-section">
          <div className="info-box">
            <strong>Receive HIP-20 native assets</strong>
            <p>
              Share this Hacash address and the exact asset serial. The serial, not display
              metadata, is the canonical asset identity.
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
          {!hideAddresses && address && (
            <button type="button" className="primary" onClick={() => void onCopyAddress()}>
              {tr("Copy Hacash address", "Αντιγραφή διεύθυνσης Hacash")}
            </button>
          )}
        </section>
      )}
    </div>
  );
}
