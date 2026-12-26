import type { AssetSummary } from "./api";

export type PortfolioSample = { at_ms: number; hac: number; hacd: number; btc_sat: number };
export type PortfolioSeries = { samples: PortfolioSample[]; retained: boolean };
export type PortfolioDays = 1 | 7 | 30;
const DAY = 86_400_000;
const SLOT = 600_000;

export function currentSample(assets: AssetSummary, now: number): PortfolioSample {
  return {
    at_ms: now, hac: assets.hac_mei, hacd: assets.hacd_count,
    btc_sat: assets.btc_wallet_satoshi + assets.btc_channel_satoshi,
  };
}

/** Drop corrupt, stale and future readings. Keep the last reading per 10-minute slot. */
export function cleanSamples(raw: PortfolioSample[], now: number): PortfolioSample[] {
  const slots = new Map<number, PortfolioSample>();
  for (const p of raw) {
    if (!p || !Number.isSafeInteger(p.at_ms) || p.at_ms > now || p.at_ms < now - 30 * DAY ||
        !Number.isFinite(p.hac) || p.hac < 0 || !Number.isSafeInteger(p.hacd) || p.hacd < 0 ||
        !Number.isSafeInteger(p.btc_sat) || p.btc_sat < 0) continue;
    const slot = Math.floor(p.at_ms / SLOT);
    if ((slots.get(slot)?.at_ms ?? -Infinity) <= p.at_ms) slots.set(slot, p);
  }
  return [...slots.values()].sort((a, b) => a.at_ms - b.at_ms);
}

type Quotes = { hacUsd: number; hacdUsd: number; btcUsd: number };
export function chartPoints(
  samples: readonly PortfolioSample[], days: PortfolioDays, prices: Quotes | null, now: number,
) {
  // The live feed supplies spot prices only. Revalue all observed balances
  // at ONE set of quotes. Do not imply historical USD prices or 1 USD per HUSD.
  const values = samples
    .filter((p) => p.at_ms >= now - days * DAY && p.at_ms <= now)
    .map((p) => ({
      at: p.at_ms, value: prices
        ? p.hac * prices.hacUsd + p.hacd * prices.hacdUsd + p.btc_sat / 1e8 * prices.btcUsd
        : p.hac,
    }))
    .filter((p) => Number.isFinite(p.value));
  if (values.length < 2) return [];
  const first = values[0].at;
  const span = values[values.length - 1].at - first;
  if (span <= 0) return [];
  const min = Math.min(...values.map((p) => p.value));
  const max = Math.max(...values.map((p) => p.value));
  return values.map(({ at, value }, i) => ({
    at, value,
    // Preserve time spacing and leave visible breaks during offline periods.
    x: 4 + 292 * ((at - first) / span),
    y: min === max ? 40 : 72 - 64 * ((value - min) / (max - min)),
    gap: i === 0 || at - values[i - 1].at > 3 * SLOT,
  }));
}
