import { useEffect, useRef, useState } from "react";
import { api, type AssetSummary, type WalletStatus } from "../api";
import { cleanSamples, currentSample, type PortfolioSample, type PortfolioSeries } from "../portfolio";

const EMPTY: PortfolioSeries = { samples: [], retained: false };

export function usePortfolio(status: WalletStatus | null, assets: AssetSummary | null, clearToken: number) {
  const enabled = !!status?.address && !status.locked && !status.privacy.hide_balances;
  const remember = status?.privacy.store_tx_history === true;
  const scope = enabled ? JSON.stringify([status.network_mode, status.address, remember, clearToken]) : "";
  const [series, setSeries] = useState({ scope: "", ...EMPTY });
  const session = useRef<PortfolioSample[]>([]);
  const loaded = useRef("");

  useEffect(() => {
    session.current = [];
    loaded.current = "";
    setSeries({ scope, ...EMPTY });
  }, [scope]);

  useEffect(() => {
    if (!scope || !assets) return;
    let active = true;
    const now = Date.now();
    const local = currentSample(assets, now);
    // The balance poll runs every 15 seconds. Only cross the IPC boundary
    // when the holdings change, the window advances, or the account changes.
    const key = JSON.stringify([scope, Math.floor(now / 600_000), local.hac, local.hacd, local.btc_sat]);
    if (loaded.current === key) return;
    session.current = cleanSamples([...session.current, local], now);
    const fallback = () => {
      if (!active) return;
      loaded.current = key;
      setSeries({ scope, samples: session.current, retained: false });
    };
    if (remember) {
      // The core scopes these snapshots to its unlocked account and network.
      // No balance, address or chart data is written to web storage.
      void api.portfolioSamples().then((rows) => {
        if (!active) return;
        if (!Array.isArray(rows) || !rows.length) return fallback();
        const samples = cleanSamples(rows, Date.now());
        if (!samples.length) return fallback();
        loaded.current = key;
        setSeries({ scope, retained: true, samples: cleanSamples([...samples, local], Date.now()) });
      }).catch(fallback);
    } else {
      fallback();
    }
    return () => { active = false; };
  }, [assets, scope, remember]);
  return series.scope === scope && enabled ? series : EMPTY;
}
