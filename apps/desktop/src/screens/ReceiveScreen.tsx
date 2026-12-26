import { useEffect, useState } from "react";
import type { WalletStatus } from "../api";
import ReceivePanel from "../components/ReceivePanel";

import type { WalletAsset } from "./types";
import { useDesktopText } from "../desktopCopy";

type Props = {
  initialAsset?: WalletAsset;
  onAssetConsumed?: () => void;
  address?: string | null;
  networkMode?: WalletStatus["network_mode"];
  ownedHacdNames?: string[];
  hideAddresses: boolean;
  clipboardSecs: number;
  busy: boolean;
  onCopyAddress: () => void;
  onNotify: (msg: string, kind: "error" | "info" | "success") => void;
};

export default function ReceiveScreen({
  initialAsset = "HAC", onAssetConsumed,
  address,
  networkMode,
  ownedHacdNames,
  hideAddresses,
  clipboardSecs,
  busy,
  onCopyAddress,
  onNotify,
}: Props) {
  const tr = useDesktopText();
  useEffect(() => { if (initialAsset !== "HAC") onAssetConsumed?.(); }, [initialAsset, onAssetConsumed]);
  const [receiveQrAmount, setReceiveQrAmount] = useState("");

  return (
    <section className="panel">
      <h2>{tr("Receive", "Λήψη")}</h2>
      <ReceivePanel
        key={networkMode}
        initialAsset={initialAsset}
        address={address}
        networkMode={networkMode}
        ownedHacdNames={ownedHacdNames}
        receiveAmount={receiveQrAmount}
        setReceiveAmount={setReceiveQrAmount}
        hideAddresses={hideAddresses}
        clipboardSecs={clipboardSecs}
        busy={busy}
        onCopyAddress={onCopyAddress}
        onNotify={onNotify}
      />
    </section>
  );
}
