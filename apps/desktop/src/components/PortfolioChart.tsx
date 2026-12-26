import { useMemo, useState } from "react";
import type { AssetPrices } from "@hacash/wallet-ui";
import { useLocale } from "../locale";
import { useDesktopText } from "../desktopCopy";
import { chartPoints, type PortfolioDays, type PortfolioSeries } from "../portfolio";
import "./portfolioChart.css";

export default function PortfolioChart({ series, prices }: {
  series: PortfolioSeries; prices: AssetPrices | null;
}) {
  const { locale } = useLocale();
  const tr = useDesktopText();
  const [days, setDays] = useState<PortfolioDays>(1);
  const [cursor, setCursor] = useState<number | null>(null);
  const points = useMemo(() => chartPoints(series.samples, days, prices, Date.now()), [series.samples, prices, days]);
  const path = useMemo(() => points.map((p) =>
    `${p.gap ? "M" : "L"}${p.x.toFixed(2)},${p.y.toFixed(2)}${p.gap ? "l0,.01" : ""}`,
  ).join(" "), [points]);
  const date = new Intl.DateTimeFormat(locale, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  const selected = points[Math.min(cursor ?? points.length - 1, points.length - 1)];
  const label = selected && date.format(selected.at);
  const value = selected && (prices
    ? selected.value.toLocaleString(locale, { style: "currency", currency: "USD", maximumFractionDigits: 4 })
    : selected.value.toLocaleString(locale, { maximumFractionDigits: 8 }) + " HAC");
  return (
    <section className="portfolio-chart" aria-label={tr("Balance history", "Ιστορικό υπολοίπων")}>
      <div className="chart-periods">
        <strong>{prices ? tr("At current quotes", "Σε τρέχουσες τιμές") : tr("HAC balance", "Υπόλοιπο HAC")}</strong>
        <div role="group" aria-label={tr("Time range", "Χρονικό εύρος")}>
          {([1, 7, 30] as const).map((range) => (
            <button type="button" key={range} aria-pressed={days === range}
              onClick={() => { setDays(range); setCursor(null); }}>
              {range === 1 ? tr("24h", "24ω") : tr(`${range}d`, `${range}ημ`)}
            </button>
          ))}
        </div>
      </div>
      {selected ? (
        <>
          <div className="chart-reading">
            <time dateTime={new Date(selected.at).toISOString()}>{label}</time>
            <strong>{value}</strong>
          </div>
          <svg viewBox="0 0 300 80" preserveAspectRatio="none" tabIndex={0} role="slider"
            aria-label={tr("Inspect balance readings", "Επιλογή μέτρησης υπολοίπου")}
            aria-valuemin={1} aria-valuemax={points.length}
            aria-valuenow={points.indexOf(selected) + 1} aria-valuetext={`${label} · ${value}`}
            onKeyDown={(event) => {
              const index = points.indexOf(selected);
              const target = ({ ArrowLeft: index - 1, ArrowRight: index + 1, ArrowUp: index + 1,
                ArrowDown: index - 1, Home: 0, End: points.length - 1 } as Record<string, number>)[event.key];
              if (target === undefined) return;
              event.preventDefault();
              setCursor(Math.max(0, Math.min(points.length - 1, target)));
            }}
            onPointerMove={(event) => {
              const box = event.currentTarget.getBoundingClientRect();
              const x = (event.clientX - box.left) * 300 / box.width;
              setCursor(points.reduce((best, p, i) => Math.abs(p.x - x) < Math.abs(points[best].x - x) ? i : best, 0));
            }}
            onPointerLeave={() => setCursor(null)}>
            <path d="M4 10H296 M4 40H296 M4 70H296" stroke="#333" strokeDasharray="3 4" />
            <path d={path} fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
            <line x1={selected.x} x2={selected.x} y1="4" y2="76" stroke="currentColor" strokeOpacity=".4"/>
            <circle cx={selected.x} cy={selected.y} r="3" fill="currentColor" />
          </svg>
          <div className="chart-reading">
            <span>{date.format(points[0].at)}</span><span>{date.format(points[points.length - 1].at)}</span>
          </div>
        </>
      ) : (
        <p>{tr("Two readings are needed. Samples are grouped into ten-minute intervals.",
          "Χρειάζονται δύο μετρήσεις. Τα δείγματα ομαδοποιούνται ανά δεκάλεπτο.")}</p>
      )}
      <small>
        {series.retained ? tr("Local history", "Τοπικό ιστορικό") : tr("This session only", "Μόνο αυτή η συνεδρία")}
        {prices ? tr(" · Balances at the latest available prices, excluding HUSD.", " · Υπόλοιπα στις τελευταίες διαθέσιμες τιμές, χωρίς HUSD.") : ""}
      </small>
    </section>
  );
}
