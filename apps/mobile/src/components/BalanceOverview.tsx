import { useMobileText } from "../mobileText";
import {
  AssetMark,
  computePortfolioUsd,
  HACD_MARKET_REFERENCE_NOTICE,
  maskUsd,
  NativeAssetBalances,
  useAssetPrices,
} from "@hacash/wallet-ui";
import { useMemo, type ReactNode } from "react";
import { api, type AssetSummary, type WalletStatus } from "../api";
import { formatHusdAmount, loadOtherAssetMetadata, splitNativeAssets } from "../husd";
import HusdIdentity from "./HusdIdentity";
import { useLocale } from "../locale";
import {
  formatBtcFromSatoshi,
  maskAssetCount,
  maskBalance,
  maskBtcFromSatoshi,
} from "../privacy";
import { WALLET_VERSION } from "../walletVersion";

type Props = {
  assets: AssetSummary | null;
  networkMode?: WalletStatus["network_mode"];
  onSendHusd?: () => void;
  onReceiveHusd?: () => void;
  hideBalances: boolean;
  topHint?: ReactNode;
  actions?: ReactNode;
};

export default function BalanceOverview({
  assets, networkMode, hideBalances, topHint, actions, onSendHusd, onReceiveHusd,
}: Props) {
  const { t, locale } = useLocale();
  const tr = useMobileText();
  const { prices, status: priceStatus } = useAssetPrices(api.fetchAssetPrices);
  const portfolio = assets && prices ? computePortfolioUsd(assets, prices) : null;
  const hacdCount = assets?.hacd_count ?? null;
  const hacdHint =
    !hideBalances && assets && assets.hacd_count > 0 && assets.hacd_names.length > 0
      ? assets.hacd_names.slice(0, 2).join(", ") + (assets.hacd_count > 2 ? "…" : "")
      : null;
  const btcWalletSat = assets?.btc_wallet_satoshi ?? 0;
  const btcChannelSat = assets?.btc_channel_satoshi ?? 0;
  const btcTotalSat = btcWalletSat + btcChannelSat;
  const btcChannelHint =
    !hideBalances && btcChannelSat > 0
      ? `+ ${formatBtcFromSatoshi(btcChannelSat)} in Fast Pay`
      : null;
  const { husd, others } = useMemo(
    () => splitNativeAssets(assets?.native_assets, networkMode),
    [assets?.native_assets, networkMode],
  );
  const nativeAssetCount = others.length;

  return (
    <div className="balance-portfolio">
      <div className="balance-portfolio-layout">
        <section className="balance-total-card">
          <div className="balance-portfolio-header">
            <span className="label">{portfolio ? tr("Priced assets", "Εκτιμώμενη αξία") : tr("HAC balance", "Υπόλοιπο HAC")}</span>
            <span className="wallet-version">HPAY {WALLET_VERSION}</span>
          </div>
          {topHint}
          <div className="balance-portfolio-total">
            {/* The USD figure leads while a price exists, and the balance leads
                when none does. The price comes from an external source that can
                be missing or stale; the balance is what the wallet itself knows,
                and "N/A" must never be the largest text on a wallet screen. */}
            {portfolio ? (
              <>
                <div className="balance-primary">
                  <span className="balance-primary-value">{maskUsd(portfolio.totalUsd, hideBalances)}</span>
                  <span className="balance-primary-unit">USD</span>
                </div>
                <p className="balance-total-usd">
                  {tr("HAC, HACD and BTC on Hacash", "HAC, HACD και BTC στο Hacash")}
                </p>
              </>
            ) : (
              <>
                <div className="balance-primary">
                  <span className="balance-primary-value">{maskBalance(assets?.hac_mei ?? null, hideBalances)}</span>
                  <span className="balance-primary-unit">HAC</span>
                </div>
                <p className="balance-total-usd">{t("prices.unavailable")}</p>
              </>
            )}
          </div>
        </section>
        {actions ? <div className="mobile-primary-actions-slot">{actions}</div> : null}
        <header className="mobile-assets-heading">
          <h2>{tr("Assets", "Στοιχεία")}</h2>
          {networkMode && <span>Hacash {networkMode}</span>}
        </header>
        <div className="balance-assets-grid">
          <MobileAsset kind="hac" label="HAC" amount={maskBalance(assets?.hac_mei ?? null, hideBalances)} usd={maskUsd(portfolio?.hacUsd, hideBalances)} unitPrice={formatUnitPrice(prices?.hacUsd)} />
          {networkMode === "mainnet" && (
            <article className="mobile-husd-card">
              <HusdIdentity compact />
              <div className="mobile-husd-value">
                <strong>{hideBalances ? "••••" : husd == null ? "N/A" : formatHusdAmount(husd)}</strong>
                <small>{tr("Excluded from USD total", "Εκτός συνόλου USD")}</small>
              </div>
              <div className="mobile-husd-actions">
                {onSendHusd && (
                  <button type="button" aria-label={tr("Send HUSD", "Αποστολή HUSD")} onClick={onSendHusd}>
                    <span aria-hidden="true">↗</span> {locale === "en" ? "Send HUSD" : t("nav.send")}
                  </button>
                )}
                {onReceiveHusd && (
                  <button type="button" aria-label={tr("Receive HUSD", "Λήψη HUSD")} onClick={onReceiveHusd}>
                    <span aria-hidden="true">↙</span> {locale === "en" ? "Receive HUSD" : t("nav.receive")}
                  </button>
                )}
              </div>
            </article>
          )}
          <MobileAsset kind="hacd" label="HACD" amount={maskAssetCount(hacdCount, hideBalances)} hint={hacdHint} usd={maskUsd(portfolio?.hacdUsd, hideBalances)} unitPrice={formatUnitPrice(prices?.hacdUsd)} />
          <MobileAsset kind="btc" label={tr("BTC on Hacash", "BTC στο Hacash")} amount={maskBtcFromSatoshi(assets ? btcTotalSat : null, hideBalances)} hint={btcChannelHint} usd={maskUsd(portfolio?.btcUsd, hideBalances)} unitPrice={formatUnitPrice(prices?.btcUsd)} />
          {networkMode !== "mainnet" && (
            <MobileAsset kind="hip20" label="HIP-20" amount={hideBalances ? "••••" : String(nativeAssetCount)} usd="Native on Hacash" />
          )}
        </div>
      </div>
      <NativeAssetBalances assets={others} hidden={hideBalances} loadMetadata={networkMode === "mainnet" ? loadOtherAssetMetadata : undefined} />
      {!hideBalances && portfolio && hacdCount != null && hacdCount > 0 ? <p className="muted small balance-usd-note">{tr(HACD_MARKET_REFERENCE_NOTICE, "Ενδεικτική τιμή αγοράς HACD, χωρίς αποτίμηση κάθε διαμαντιού.")}</p> : null}
      {!hideBalances && priceStatus === "stale" ? <p className="muted small balance-usd-note">{t("prices.stale")}</p> : null}
    </div>
  );
}

/**
 * One unit of the asset in USD.
 *
 * Not masked by the privacy setting: hiding balances hides what this wallet
 * holds, and a public market price says nothing about the holder. Shown with no
 * change percentage, because the price feed carries a spot value with no history
 * behind it and there is nothing to draw an arrow from.
 */
function formatUnitPrice(value: number | undefined): string | null {
  if (value == null || !Number.isFinite(value) || value <= 0) return null;
  const digits = value < 1 ? 4 : 2;
  return `$${value.toLocaleString("en-US", {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  })}`;
}

function MobileAsset({ kind, label, amount, hint, usd, unitPrice }: { kind: "hac" | "hacd" | "btc" | "hip20"; label: string; amount: string; hint?: string | null; usd: string; unitPrice?: string | null }) {
  const tr = useMobileText();
  return (
    <article className={`balance-asset-card balance-asset-card-${kind}`}>
      <header className="balance-asset-heading">
        <AssetMark kind={kind} size="sm" />
        <span className="symbol">
          {label}
          {unitPrice ? <small className="balance-asset-unit-price">{unitPrice} {tr("each", "ανά μονάδα")}</small> : null}
        </span>
      </header>
      <span className="amount">{amount}</span>
      {hint ? <span className="hint">{hint}</span> : null}
      <span className="usd">{usd}</span>
    </article>
  );
}
