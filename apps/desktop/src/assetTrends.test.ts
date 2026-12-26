import { describe, expect, it } from "vitest";
import { chartPoints, cleanSamples, currentSample } from "./portfolio";
import type { AssetSummary } from "./api";
import {
  appendAssetSnapshot,
  assetSnapshot,
  emptyAssetTrends,
  trendDirection,
  trendPolyline,
} from "./assetTrends";

function summary(overrides: Partial<AssetSummary> = {}): AssetSummary {
  return {
    hac_mei: 0,
    hacd_count: 0,
    hacd_names: [],
    btc_wallet_satoshi: 0,
    btc_channel_satoshi: 0,
    native_assets: [],
    ...overrides,
  };
}

describe("desktop asset trends", () => {
  it("derives every indicator from the real wallet asset fields", () => {
    expect(
      assetSnapshot(
        summary({
          hac_mei: 25,
          hacd_count: 3,
          btc_wallet_satoshi: 40,
          btc_channel_satoshi: 2,
          native_assets: [
            { serial: "1", amount: "10" },
            { serial: "2", amount: "20" },
          ],
        }),
      ),
    ).toEqual({ hac: 25, hacd: 3, hip20: 2, btc: 42 });
  });

  it("keeps a bounded refresh history for each asset", () => {
    let history = emptyAssetTrends();
    for (let value = 1; value <= 5; value += 1) {
      history = appendAssetSnapshot(history, summary({ hac_mei: value }), 3);
    }
    expect(history.hac).toEqual([3, 4, 5]);
    expect(history.hacd).toHaveLength(3);
  });

  it("reports rising, falling and unchanged balances", () => {
    expect(trendDirection([1, 2, 3])).toBe("up");
    expect(trendDirection([3, 2, 1])).toBe("down");
    expect(trendDirection([2, 2, 2])).toBe("flat");
    expect(trendDirection([2])).toBe("flat");
  });

  it("draws increases upward and decreases downward", () => {
    expect(trendPolyline([1, 2])).toBe("4,26 116,4");
    expect(trendPolyline([2, 1])).toBe("4,4 116,26");
    expect(trendPolyline([])).toBe("4,15 116,15");
  });

  it("sanitizes invalid samples instead of emitting invalid SVG", () => {
    const points = trendPolyline([Number.NaN, Number.POSITIVE_INFINITY, -1]);
    expect(points).toBe("4,15 60,15 116,15");
    expect(points).not.toMatch(/NaN|Infinity/);
  });
});

describe("local portfolio readings", () => {
  const now = 1_800_000_000_000;
  const day = 86_400_000;
  const sample = (age: number) => ({ at_ms: now - age, hac: 2, hacd: 3, btc_sat: 50_000_000 });
  it("uses real timestamps, trims stale data and deduplicates each ten-minute interval", () => {
    const readings = cleanSamples([
      sample(0), sample(400), sample(550), sample(1_200_000), sample(-100), sample(31 * day),
      { ...sample(day), hac: NaN }, { ...sample(3 * day), hacd: -1 }, { ...sample(4 * day), btc_sat: .5 },
    ], now + 50);
    expect(readings).toEqual([sample(1_200_000), sample(400), sample(0)]);
  });
  it("filters 24h, 7d and 30d independently and breaks the line while offline", () => {
    const readings = [8 * day, 2 * day, day, 600_000, 0].map(sample);
    const points = chartPoints(readings, 1, null, now);
    expect(points.map((p) => p.value)).toEqual([2, 2, 2]);
    expect(points[1].gap).toBe(true);
    expect(points[2].gap).toBe(false);
    expect(points[1].x).toBeGreaterThan(290);
    expect(points.every((p) => p.y === 40)).toBe(true);
    expect(chartPoints(readings, 7, null, now)).toHaveLength(4);
    expect(chartPoints(readings, 30, null, now)).toHaveLength(5);
    expect(chartPoints([sample(day)], 1, null, now)).toEqual([]);
  });
  it("uses one price set for the observed holdings, includes channel BTC and never prices HUSD", () => {
    const current = currentSample(summary({
      hac_mei: 2, hacd_count: 3, btc_wallet_satoshi: 48_000_000, btc_channel_satoshi: 2_000_000,
      native_assets: [{ serial: "1027", amount: "9999999999" }],
    }), now);
    expect(current).toEqual(sample(0));
    const prices = { hacUsd: 1.5, hacdUsd: 2, btcUsd: 100 };
    expect(chartPoints([sample(day), current], 1, prices, now)[1].value).toBe(59);
  });
});
