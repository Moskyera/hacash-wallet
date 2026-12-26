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
import type { OpenAsset, WalletAsset } from "../screens/types";
import { useDesktopText } from "../desktopCopy";
import type { PortfolioSeries } from "../portfolio";
import PortfolioChart from "./PortfolioChart";
import HusdIdentity from "./HusdIdentity";
import {
  trendDirection,
  trendPolyline,
  type AssetTrendHistory,
} from "../assetTrends";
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
  portfolioSeries?: PortfolioSeries;
  onAsset?: OpenAsset;
  canSend?: boolean;
  onToggleBalances?: () => void;
  busy?: boolean;
  networkMode?: WalletStatus["network_mode"];
  trends: AssetTrendHistory;
  hideBalances: boolean;
  topHint?: ReactNode;
  shortcuts?: ReactNode;
};

export default function BalanceOverview({ assets, networkMode, trends, hideBalances, topHint, shortcuts, portfolioSeries, onAsset, canSend, onToggleBalances, busy }: Props) {
  const { t, locale } = useLocale();
  const display = useMemo(() => {
    // Group the whole part without converting the original balance to a float.
    // Form inputs, clipboard data and transaction amounts stay canonical.
    const fmt = new Intl.NumberFormat(locale, { numberingSystem: "latn" });
    const decimal = fmt.formatToParts(1.1).find((p) => p.type === "decimal")?.value ?? ".";
    return (value: string) => {
      if (!/^\d+(?:\.\d+)?$/.test(value)) return value;
      const [whole, fraction] = value.split(".");
      return fmt.format(BigInt(whole)) + (fraction ? decimal + fraction : "");
    };
  }, [locale]);
  const { prices, status: priceStatus } = useAssetPrices(api.fetchAssetPrices);
  const portfolio = assets && prices ? computePortfolioUsd(assets, prices) : null;

  const tr = useDesktopText();
  const toggleLabel = hideBalances ? tr("Show balances", "Εμφάνιση υπολοίπων") : tr("Hide balances", "Απόκρυψη υπολοίπων");
  const actions = (asset: WalletAsset) => onAsset ? (
    <div className="portfolio-card-tools">
      {canSend && <button type="button" disabled={busy} onClick={() => onAsset("send", asset)}
        aria-label={tr(`Send ${asset}`, `Αποστολή ${asset}`)}>↑ {tr("Send", "Αποστολή")}</button>}
      <button type="button" disabled={busy} onClick={() => onAsset("receive", asset)}
        aria-label={tr(`Receive ${asset}`, `Λήψη ${asset}`)}>↓ {tr("Receive", "Λήψη")}</button>
    </div>
  ) : null;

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
      ? `+ ${formatBtcFromSatoshi(btcChannelSat)} ${tr("in Fast Pay", "στο Fast Pay")}`
      : null;
  const { husd, others } = useMemo(
    () => splitNativeAssets(assets?.native_assets_available === false ? undefined : assets?.native_assets, networkMode),
    [assets?.native_assets, assets?.native_assets_available, networkMode],
  );
  const nativeAssetCount = others.length;

  return (
    <div className="balance-portfolio">
      <div className="balance-portfolio-layout">
        <section className="balance-total-card">
          <div className="balance-portfolio-header">
            <span className="label">
              {tr("Priced assets", "Στοιχεία με τιμή αγοράς")}
              {onToggleBalances && <button type="button" className="portfolio-eye" disabled={busy}
                onClick={onToggleBalances} aria-label={toggleLabel} title={toggleLabel}>
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <path d="M2 12Q12 -3 22 12Q12 27 2 12Z"/><circle cx="12" cy="12" r="3"/>
                  {hideBalances && <path d="M3 3L21 21"/>}
                </svg>
              </button>}
            </span>
            <span className="wallet-version">HPAY {WALLET_VERSION}</span>
          </div>
          {topHint}
          <div className="balance-portfolio-total">
            {/* The USD figure leads, as the design asks, but only while a price is
                actually available. It comes from an external source that can be
                missing or stale, and the balance is the number the wallet itself
                knows. When there is no price, the balance leads instead: "N/A"
                must never be the largest text on a wallet screen. */}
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
                  <span className="balance-primary-value">{display(maskBalance(assets?.hac_mei ?? null, hideBalances))}</span>
                  <span className="balance-primary-unit">HAC</span>
                </div>
                <p className="balance-total-usd">{t("prices.unavailable")}</p>
              </>
            )}
          </div>
          {!hideBalances && portfolioSeries && <PortfolioChart series={portfolioSeries} prices={prices} />}
          {shortcuts}
        </section>
        <div className="balance-assets-grid">
          <AssetCard kind="hac" actions={actions("HAC")} label="HAC" amount={display(maskBalance(assets?.hac_mei ?? null, hideBalances))} usd={maskUsd(portfolio?.hacUsd, hideBalances)} unitPrice={formatUnitPrice(prices?.hacUsd)} trend={hideBalances ? [] : trends.hac} />
          <AssetCard kind="hacd" actions={actions("HACD")} label="HACD" amount={display(maskAssetCount(hacdCount, hideBalances))} hint={hacdHint} usd={maskUsd(portfolio?.hacdUsd, hideBalances)} unitPrice={formatUnitPrice(prices?.hacdUsd)} trend={hideBalances ? [] : trends.hacd} />
          {networkMode === "mainnet" ? (
            <article className="balance-asset-card balance-asset-card-husd">
              <HusdIdentity />
              <span className="amount">{hideBalances ? "••••" : husd == null ? "N/A" : display(formatHusdAmount(husd))}</span>
              <span className="usd">{tr("Excluded from USD total", "Εκτός συνόλου USD")}</span>
              <span className="husd-network">{tr("Hacash mainnet · HIP-20", "Κύριο δίκτυο Hacash · HIP-20")}</span>
              {actions("HUSD")}
            </article>
          ) : (
            <AssetCard kind="hip20" actions={actions("HIP20")} label={tr("HIP-20 assets", "Στοιχεία HIP-20")} amount={hideBalances ? "••••" : `${nativeAssetCount}`} hint={hideBalances ? null : nativeAssetCount === 1 ? tr("1 native asset", "1 εγγενές στοιχείο") : tr(`${nativeAssetCount} native assets`, `${nativeAssetCount} εγγενή στοιχεία`)} usd={hideBalances || nativeAssetCount > 0 ? tr("Native on Hacash", "Στο Hacash") : tr("No assets detected", "Δεν βρέθηκαν στοιχεία")} trend={hideBalances ? [] : trends.hip20} />
          )}
          <AssetCard kind="btc" actions={actions("BTC")} label={tr("BTC on Hacash", "BTC στο Hacash")} amount={display(maskBtcFromSatoshi(assets ? btcTotalSat : null, hideBalances))} hint={btcChannelHint} usd={maskUsd(portfolio?.btcUsd, hideBalances)} unitPrice={formatUnitPrice(prices?.btcUsd)} trend={hideBalances ? [] : trends.btc} />
        </div>
      </div>

      <NativeAssetBalances assets={others} hidden={hideBalances} loadMetadata={networkMode === "mainnet" ? loadOtherAssetMetadata : undefined} />

      {!hideBalances && portfolio && hacdCount != null && hacdCount > 0 ? (
        <p className="muted small-note balance-usd-note">{tr(HACD_MARKET_REFERENCE_NOTICE, "Η ενδεικτική τιμή HACD αφορά την αγορά συνολικά. Η αξία κάθε διαμαντιού μπορεί να διαφέρει.")}</p>
      ) : null}
      {!hideBalances && priceStatus === "unavailable" && (
        <p className="muted small-note balance-usd-note">{t("prices.unavailable")}</p>
      )}
      {!hideBalances && priceStatus === "stale" && (
        <p className="muted small-note balance-usd-note">{t("prices.stale")}</p>
      )}
    </div>
  );
}

/**
 * One unit of the asset in USD.
 *
 * Deliberately not masked by the privacy setting. Hiding balances hides what
 * this wallet holds; a public market price says nothing about the holder, so
 * blanking it would cost readability and buy no privacy.
 */
function formatUnitPrice(value: number | undefined): string | null {
  if (value == null || !Number.isFinite(value) || value <= 0) return null;
  const digits = value < 1 ? 4 : 2;
  return `$${value.toLocaleString("en-US", {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  })}`;
}

type AssetCardProps = {
  kind: "hac" | "hacd" | "btc" | "hip20";
  label: string;
  amount: string;
  hint?: string | null;
  usd: string;
  /**
   * Spot price of one unit. Shown without a change percentage on purpose:
   * the price feed carries a spot value only, so there is no 24-hour figure
   * to compare against and nothing to render an arrow from.
   */
  unitPrice?: string | null;
  trend: number[];
  actions?: ReactNode;
};

function AssetCard({ kind, label, amount, hint, usd, unitPrice, trend, actions }: AssetCardProps) {
  const points = trendPolyline(trend);
  const direction = trendDirection(trend);

  return (
    <article className={`balance-asset-card balance-asset-card-${kind}`}>
      <header className="balance-asset-heading">
        <AssetMark kind={kind} size="md" />
        <span className="symbol">{label}</span>
      </header>
      <span className="amount">{amount}</span>
      {hint ? <span className="hint">{hint}</span> : null}
      <span className="usd">{usd}</span>
      {unitPrice ? <span className="balance-asset-unit-price">{unitPrice}</span> : null}
      {trend.length > 1 && trend.some((v) => v !== trend[0]) && <svg
        className={`asset-trend asset-trend-${direction}`}
        viewBox="0 0 120 30"
        preserveAspectRatio="none"
        role="img"
        aria-label={`${label} balance trend: ${direction}`}
      >
        <polyline key={points} points={points} pathLength="1" />
      </svg>}
      {actions}
    </article>
  );
}
