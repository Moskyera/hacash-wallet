import { useMobileText } from "../mobileText";
import {
  NativeAssetSendForm,
  type NativeAssetBalance,
  type NativeAssetSendPreview,
} from "@hacash/wallet-ui";
import { api, type PlatformSecurityStatus, type WalletSettings, type WalletStatus } from "../api";
import { husdSendNotice, loadOtherAssetMetadata, matchesHusdPreview, splitNativeAssets } from "../husd";
import HusdSendForm from "./HusdSendForm";
import HusdIdentity from "./HusdIdentity";
import { authorizePreparedOperation } from "../preparedAuthorization";
import { formatInvokeError } from "../formatInvokeError";
import { maskAddress } from "../privacy";
import { hapticSuccess } from "../utils/haptic";

type Props = {
  mode: "HUSD" | "HIP20";
  status: WalletStatus | null;
  assets?: readonly NativeAssetBalance[];
  busy: boolean;
  setBusy: (busy: boolean) => void;
  settings: WalletSettings | null;
  platformSec: PlatformSecurityStatus | null;
  hideBalances: boolean;
  hideAddresses: boolean;
  onToast: (message: string, kind: "success" | "info" | "error") => void;
  onRefresh: () => Promise<void>;
};

export default function NativeAssetSendPanel({
  mode,
  status,
  assets,
  busy,
  setBusy,
  settings,
  platformSec,
  hideBalances,
  hideAddresses,
  onToast,
  onRefresh,
}: Props) {
  const tr = useMobileText();
  const { husd, others } = splitNativeAssets(assets, status?.network_mode);
  const isHusd = mode === "HUSD";

  const confirm = async (preview: NativeAssetSendPreview) => {
    const prepared = await api.prepareSendNativeAsset(
      preview.to,
      preview.serial,
      preview.amount,
    );
    if (isHusd) {
      if (!matchesHusdPreview(prepared, preview)) {
        throw new Error(tr("HUSD payment details or the HAC fee changed. Review a new preview before signing.", "Τα στοιχεία ή το τέλος HAC άλλαξαν. Έλεγξε ξανά την πληρωμή HUSD πριν υπογράψεις."));
      }
      if (!prepared.authorization_required || prepared.webauthn_required) {
        throw new Error(tr("This operation cannot use mobile biometric confirmation. No payment was signed.", "Η συσκευή δεν μπορεί να εγκρίνει βιομετρικά αυτή τη συναλλαγή. Δεν υπογράφηκε πληρωμή."));
      }
    }
    await authorizePreparedOperation(
      prepared,
      platformSec?.native_biometric_available ?? false,
      settings?.biometric_send_enabled ?? true,
    );
    const result = await api.executePreparedNativeAsset(prepared.id);
    const name = isHusd ? "HUSD" : "HIP-20";
    const progress = result.pending
      ? tr("transfer submitted · awaiting confirmation", "· η μεταφορά υποβλήθηκε και αναμένει επιβεβαίωση")
      : tr("transfer submitted", "· η μεταφορά υποβλήθηκε");
    onToast(`${name} ${progress}${hideAddresses ? "" : ` · ${result.tx_hash}`}`, "success");
    hapticSuccess();
    try {
      await onRefresh();
    } catch {
      onToast(tr("Transfer submitted. Refresh Home to update your balance.", "Η μεταφορά υποβλήθηκε. Ανανέωσε την αρχική οθόνη για το νέο υπόλοιπο."), "info");
    }
  };

  if (!status || status.locked || status.watch_only || status.hardware_signing_mode === "airgap_only") return null;
  if (isHusd) {
    if (status.network_mode !== "mainnet") return null;
    const notice = husdSendNotice(status, settings, platformSec, tr);
    if (notice || !status.address) {
      return <><HusdIdentity /><p role="alert" className="mobile-husd-note">{notice}</p></>;
    }
    return (
      <HusdSendForm
        address={status.address}
        balance={husd}
        busy={busy}
        setBusy={setBusy}
        hideBalances={hideBalances}
        hideAddresses={hideAddresses}
        onConfirm={confirm}
        onError={(message) => onToast(message, "error")}
      />
    );
  }
  if (status.network_mode === "mainnet" && others.length === 0) {
    return <p className="muted small">{tr("No other HIP-20 assets to send. Select HUSD to transfer asset #1027.", "Δεν υπάρχουν άλλα στοιχεία HIP-20 για αποστολή. Επίλεξε HUSD για μεταφορά του #1027.")}</p>;
  }

  return (
    <NativeAssetSendForm
      active
      assets={others}
      busy={busy}
      hideBalances={hideBalances}
      formatAddress={(address) => maskAddress(address, hideAddresses)}
      onBusy={setBusy}
      loadMetadata={status.network_mode === "mainnet" && !hideBalances ? loadOtherAssetMetadata : undefined}
      onPreview={api.previewSendNativeAsset}
      onConfirm={confirm}
      onError={(error) => onToast(formatInvokeError(error), "error")}
    />
  );
}
