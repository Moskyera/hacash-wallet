import { useDesktopText } from "../desktopCopy";
import {
  NativeAssetSendForm,
  type NativeAssetBalance,
  type NativeAssetSendPreview,
} from "@hacash/wallet-ui";
import { api, type WalletStatus } from "../api";
import { loadOtherAssetMetadata, matchesHusdPreview, splitNativeAssets } from "../husd";
import HusdSendForm from "./HusdSendForm";
import { authorizePreparedOperation } from "../preparedAuthorization";
import { formatInvokeError } from "../formatInvokeError";
import { maskAddress, maskHash } from "../privacy";

type Props = {
  active: boolean;
  assets?: readonly NativeAssetBalance[];
  mode: "HUSD" | "HIP20";
  networkMode?: WalletStatus["network_mode"];
  address?: string | null;
  blocked: boolean;
  busy: boolean;
  setBusy: (busy: boolean) => void;
  nativeBioAvailable: boolean;
  watchOnly: boolean;
  hideBalances: boolean;
  hideAddresses: boolean;
  onNotify: (message: string, kind: "success" | "info" | "error") => void;
  onSent: () => Promise<void>;
};

export default function NativeAssetSendPanel({
  active,
  assets,
  mode,
  networkMode,
  address,
  blocked,
  busy,
  setBusy,
  nativeBioAvailable,
  watchOnly,
  hideBalances,
  hideAddresses,
  onNotify,
  onSent,
}: Props) {
  const tr = useDesktopText();
  const { husd, others } = splitNativeAssets(assets, networkMode);
  const confirm = async (preview: NativeAssetSendPreview) => {
    const prepared = await api.prepareSendNativeAsset(
      preview.to,
      preview.serial,
      preview.amount,
    );
    if (mode === "HUSD" && !matchesHusdPreview(prepared, preview)) {
      throw new Error(tr("HUSD payment details or the HAC fee changed. Review a new preview before signing.", "Τα στοιχεία πληρωμής HUSD ή το τέλος σε HAC άλλαξαν. Έλεγξε νέα προεπισκόπηση πριν υπογράψεις."));
    }
    await authorizePreparedOperation(prepared, nativeBioAvailable);
    const result = await api.executePreparedNativeAsset(prepared.id);
    const name = mode === "HUSD" ? "HUSD" : "HIP-20";
    onNotify(`${tr(`${name} transfer submitted`, `Υποβλήθηκε η μεταφορά ${name}`)} · ${maskHash(result.tx_hash, hideAddresses)}`, "success");
    try {
      await onSent();
    } catch {
      // The node already accepted the transfer. Never present a refresh error as a failed send.
      onNotify(tr("Transfer submitted. Refresh the wallet to see the updated balance.", "Η μεταφορά υποβλήθηκε. Ανανέωσε το πορτοφόλι για να δεις το νέο υπόλοιπο."), "info");
    }
  };

  if (mode === "HUSD") {
    if (!active || networkMode !== "mainnet" || !address) return null;
    if (watchOnly) return <div className="info-box">{tr("Watch-only wallets cannot send HUSD.", "Τα πορτοφόλια μόνο για προβολή δεν μπορούν να στείλουν HUSD.")}</div>;
    return (
      <HusdSendForm
        address={address}
        balance={husd}
        busy={busy}
        blocked={blocked}
        setBusy={setBusy}
        hideBalances={hideBalances}
        hideAddresses={hideAddresses}
        onConfirm={confirm}
        onError={(message) => onNotify(message, "error")}
      />
    );
  }

  if (networkMode === "mainnet" && others.length === 0) {
    return <div className="info-box">{tr("No other HIP-20 assets to send. Select HUSD to transfer asset #1027.", "Δεν υπάρχουν άλλα στοιχεία HIP-20 προς αποστολή. Επίλεξε HUSD για μεταφορά του στοιχείου #1027.")}</div>;
  }

  return (
    <NativeAssetSendForm
      active={active}
      assets={others}
      busy={busy}
      watchOnly={watchOnly}
      hideBalances={hideBalances}
      formatAddress={(address) => maskAddress(address, hideAddresses)}
      onBusy={setBusy}
      loadMetadata={networkMode === "mainnet" && !hideBalances ? loadOtherAssetMetadata : undefined}
      onPreview={api.previewSendNativeAsset}
      onConfirm={confirm}
      onError={(error) => onNotify(formatInvokeError(error), "error")}
    />
  );
}
