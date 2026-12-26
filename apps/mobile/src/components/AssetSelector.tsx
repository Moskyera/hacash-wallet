import { PAYMENT_ASSETS, type PaymentAsset } from "@hacash/wallet-ui";

export type MobilePaymentAsset = PaymentAsset | "HUSD";

type Props = {
  value: MobilePaymentAsset;
  onChange: (asset: MobilePaymentAsset) => void;
  mainnet: boolean;
  disabled?: boolean;
};

const mainnetAssets = [
  ...PAYMENT_ASSETS.slice(0, 2),
  { id: "HUSD", symbol: "HUSD", label: "Bridged USD" } as const,
  ...PAYMENT_ASSETS.slice(2),
];

export default function AssetSelector({ value, onChange, mainnet, disabled = false }: Props) {
  const choices = mainnet ? mainnetAssets : PAYMENT_ASSETS;
  return (
    <div className="asset-selector" role="tablist" aria-label="Payment asset">
      {choices.map((a) => (
        <button
          key={a.id}
          type="button"
          role="tab"
          disabled={disabled}
          aria-label={`${a.symbol} · ${a.label}`}
          aria-selected={value === a.id}
          className={`asset-chip ${value === a.id ? "selected" : ""}`}
          onClick={() => onChange(a.id)}
        >
          <span className="asset-symbol">{a.symbol}</span>
          <span className="asset-label">{a.label}</span>
        </button>
      ))}
    </div>
  );
}
