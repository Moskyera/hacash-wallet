import { useCallback, useEffect, useRef, useState } from "react";
import {
  api,
  BillSummary,
  DustWhisperSettings,
  FastPayStatus,
  HubHealth,
  PlatformSecurityStatus,
  TxRecord,
  AssetSummary,
  WalletSettings,
  WalletStatus,
} from "../api";
import { hasWhisperRelays, resolveDustWhisper } from "../dustWhisper";
import { formatInvokeError } from "../formatInvokeError";
import { authorizePreparedOperation } from "../preparedAuthorization";
import { DEFAULT_PRIVACY } from "../privacy";
import { loadWalletName, saveWalletName } from "../walletName";

export type AuthScreen = "welcome" | "unlock" | "app";

export function useWalletSession(showToast: (msg: string, kind: "success" | "info" | "error") => void) {
  const [authScreen, setAuthScreen] = useState<AuthScreen>("welcome");
  const [status, setStatus] = useState<WalletStatus | null>(null);
  const [settings, setSettings] = useState<WalletSettings | null>(null);
  const [balance, setBalance] = useState<number | null>(null);
  const [assets, setAssets] = useState<AssetSummary | null>(null);
  const [fastPay, setFastPay] = useState<FastPayStatus | null>(null);
  const [hubHealth, setHubHealth] = useState<HubHealth | null>(null);
  const [history, setHistory] = useState<TxRecord[]>([]);
  const [bills, setBills] = useState<BillSummary[]>([]);
  const [platformSec, setPlatformSec] = useState<PlatformSecurityStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [booting, setBooting] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [walletName, setWalletName] = useState("");
  const [walletNameDraft, setWalletNameDraft] = useState("");
  const statusRequestRef = useRef<Promise<WalletStatus> | null>(null);

  const privacy = settings?.privacy ?? status?.privacy ?? DEFAULT_PRIVACY;
  const dustWhisper = settings?.dust_whisper ?? status?.dust_whisper;
  const watchOnly = status?.watch_only ?? false;

  const fetchStatus = useCallback((): Promise<WalletStatus> => {
    if (statusRequestRef.current) return statusRequestRef.current;
    const request = api.status().finally(() => {
      if (statusRequestRef.current === request) statusRequestRef.current = null;
    });
    statusRequestRef.current = request;
    return request;
  }, []);

  const clearUnlockedState = useCallback(() => {
    setBalance(null);
    setAssets(null);
    setFastPay(null);
    setHubHealth(null);
    setHistory([]);
    setBills([]);
  }, []);

  const loadWalletData = useCallback(async () => {
    const results = await Promise.allSettled([
      api.assetSummary(),
      api.fastPayStatus(),
      api.txHistory(),
      api.listBillSummaries(),
      api.getSettings(),
      api.platformSecurity(),
    ]);

    const pick = <T,>(idx: number): T | null =>
      results[idx].status === "fulfilled" ? (results[idx] as PromiseFulfilledResult<T>).value : null;

    const summary = pick<AssetSummary>(0);
    const fp = pick<FastPayStatus>(1);
    const hist = pick<TxRecord[]>(2);
    const billRows = pick<BillSummary[]>(3);
    const cfg = pick<WalletSettings>(4);
    const plat = pick<PlatformSecurityStatus>(5);

    const nodeErr = results
      .slice(0, 2)
      .find((r) => r.status === "rejected") as PromiseRejectedResult | undefined;

    // The local ledger remains useful even when the node cannot serve a balance.
    if (hist) setHistory(hist);
    if (summary) {
      setAssets(summary);
      setBalance(summary.hac_mei);
    } else {
      setAssets(null);
      setBalance(null);
      if (nodeErr) {
        throw nodeErr.reason;
      }
    }

    if (fp) setFastPay(fp);
    if (billRows) setBills(billRows);
    if (cfg) setSettings(cfg);
    setPlatformSec(plat);
    return cfg ?? (await api.getSettings());
  }, []);

  const refresh = useCallback(async () => {
    const s = await fetchStatus();
    setStatus(s);
    if (!s.has_wallet) {
      clearUnlockedState();
      setAuthScreen("welcome");
      return;
    }
    if (s.locked) {
      setAuthScreen("unlock");
      clearUnlockedState();
      try {
        const [cfg, plat] = await Promise.all([
          api.getSettings(),
          api.platformSecurity().catch(() => null),
        ]);
        setSettings(cfg);
        if (plat) setPlatformSec(plat);
      } catch {
        /* settings readable while locked */
      }
      return;
    }
    setAuthScreen("app");
    await loadWalletData();
  }, [clearUnlockedState, fetchStatus, loadWalletData]);

  useEffect(() => {
    void refresh()
      .catch((e) => showToast(formatInvokeError(e), "error"))
      .finally(() => setBooting(false));
  }, [refresh, showToast]);

  useEffect(() => {
    if (authScreen !== "app" || !status || status.locked) return;
    let active = true;
    let inFlight = false;

    const pollStatus = async () => {
      if (!active || inFlight || document.visibilityState === "hidden") return;
      inFlight = true;
      try {
        const next = await fetchStatus();
        if (!active) return;
        setStatus(next);
        if (!next.has_wallet) {
          clearUnlockedState();
          setAuthScreen("welcome");
        } else if (next.locked) {
          clearUnlockedState();
          setAuthScreen("unlock");
        }
      } catch {
        // A transient status failure must not interrupt the unlocked screen.
      } finally {
        inFlight = false;
      }
    };

    const id = window.setInterval(() => void pollStatus(), 5_000);
    return () => {
      active = false;
      window.clearInterval(id);
    };
  }, [authScreen, clearUnlockedState, fetchStatus, status?.locked]);

  useEffect(() => {
    if (authScreen !== "app" || !status?.address || status.locked || busy || refreshing
      || !privacy.store_tx_history || status.hardware_signing_mode === "airgap_only") return;
    const pending = history.filter((row) => row.asset_serial && row.status === "pending"
      && row.network_mode === status.network_mode);
    if (!pending.length) return;

    // Rust owns confirmation checks and filters queries by account and current network.
    // Timers never sign, bump the idle timeout, or retry a payment.
    let active = true;
    let inFlight = false;
    const pollHistory = async () => {
      if (!active || inFlight || document.visibilityState === "hidden") return;
      inFlight = true;
      try {
        const next = await api.txHistory();
        if (!active) return;
        const confirmed = next.some((row) => row.status === "confirmed" && pending.some(
          (previous) => previous.tx_hash === row.tx_hash && previous.timestamp === row.timestamp,
        ));
        if (confirmed) {
          const updated = await api.assetSummary().catch(() => null);
          if (!active) return;
          setAssets(updated);
          setBalance(updated?.hac_mei ?? null);
        }
        setHistory(next);
      } catch {
        // A temporary connection failure leaves the existing status unchanged.
      } finally {
        inFlight = false;
      }
    };
    const id = window.setInterval(() => void pollHistory(), 15_000);
    return () => {
      active = false;
      window.clearInterval(id);
    };
  }, [authScreen, history, status?.address, status?.node_url, status?.network_mode, status?.locked,
      status?.hardware_signing_mode, busy, refreshing, privacy.store_tx_history,
      privacy.hide_addresses, privacy.hide_balances]);

  useEffect(() => {
    setWalletName(loadWalletName(status?.address));
    setWalletNameDraft(loadWalletName(status?.address));
  }, [status?.address]);

  const handlePullRefresh = useCallback(async () => {
    setRefreshing(true);
    try {
      await refresh();
      showToast("Balance updated.", "success");
    } catch (e) {
      showToast(formatInvokeError(e), "error");
    } finally {
      setRefreshing(false);
    }
  }, [refresh, showToast]);

  const handleLock = useCallback(async () => {
    await api.lock();
    clearUnlockedState();
    await refresh();
    showToast("Wallet locked.", "info");
  }, [clearUnlockedState, refresh, showToast]);

  const handleEnableFastPay = useCallback(async () => {
    setBusy(true);
    try {
      const hubAddress = settings?.hub_right_address?.trim();
      if (!hubAddress) {
        throw new Error("Choose an online Fast Pay provider first.");
      }
      const deposit = fastPay?.default_deposit_mei;
      if (deposit == null || !Number.isFinite(deposit) || deposit <= 0) {
        throw new Error("Fast Pay did not publish a valid channel deposit.");
      }
      const prepared = await api.prepareChannelOpen(hubAddress, String(deposit), "0");
      await authorizePreparedOperation(
        prepared,
        platformSec?.native_biometric_available ?? false,
        settings?.biometric_send_enabled ?? true,
      );
      await api.executePreparedChannelOpen(prepared.id);
      setFastPay(await api.fastPayStatus());
      await refresh();
      showToast("Fast Pay channel submitted.", "success");
    } catch (e) {
      showToast(formatInvokeError(e), "error");
    } finally {
      setBusy(false);
    }
  }, [
    fastPay?.default_deposit_mei,
    platformSec?.native_biometric_available,
    refresh,
    settings?.biometric_send_enabled,
    settings?.hub_right_address,
    showToast,
  ]);
  const handleDisableFastPay = useCallback(async () => {
    setBusy(true);
    try {
      // closeChannel() can never succeed: the core passes the second-factor
      // threshold itself as the policed amount, so the requirement is never None
      // and the unprepared path is always refused. Closing a channel signs a real
      // settlement, so it belongs in the prepared ceremony, which is what the Fast
      // Pay screen already does.
      const prepared = await api.prepareChannelClose();
      await authorizePreparedOperation(
        prepared,
        platformSec?.native_biometric_available ?? false,
        settings?.biometric_send_enabled ?? true,
      );
      const tx = await api.executePreparedChannelClose(prepared.id);
      const fp = await api.fastPayStatus();
      setFastPay(fp);
      await refresh();
      showToast(`Fast Pay disabled (${tx.slice(0, 12)}…)`, "success");
    } catch (e) {
      showToast(formatInvokeError(e), "error");
    } finally {
      setBusy(false);
    }
  }, [platformSec, refresh, settings, showToast]);

  const handleClearHistory = useCallback(async () => {
    setBusy(true);
    try {
      await api.clearHistory();
      setHistory([]);
      showToast("History cleared.", "success");
    } catch (e) {
      showToast(formatInvokeError(e), "error");
    } finally {
      setBusy(false);
    }
  }, [showToast]);

  const handleSaveWalletName = useCallback(() => {
    if (!status?.address) return;
    saveWalletName(status.address, walletNameDraft);
    setWalletName(walletNameDraft.trim());
    showToast("Wallet name saved.", "success");
  }, [status?.address, walletNameDraft, showToast]);

  /**
   * Save a privacy toggle, and say so when it cannot be saved.
   *
   * This had no try/catch, and every call site is a bare `void` call
   * (`onPersistPrivacy: (p) => void session.persistPrivacy(p)`, and each
   * checkbox is `onChange={(e) => void onPersistPrivacy({...})}`). So a rejected
   * `wallet_update_privacy_settings` became an unhandled rejection: no toast, no
   * error, nothing. And because the checked state is derived from
   * `settings?.privacy ?? status?.privacy ?? DEFAULT_PRIVACY`, the box snapped
   * straight back with no reason on screen. Six controls behaved that way,
   * including whether transaction history is stored at all.
   *
   * There was a second path too: when `settings` was null the command succeeded
   * but `setSettings` was skipped, so the toggle reverted AFTER "Privacy settings
   * saved." had been shown. That case is now named rather than celebrated.
   *
   * `persistDustWhisper`, twenty lines below, already did this, so the omission
   * was local rather than a house style.
   */
  const persistPrivacy = useCallback(
    async (patch: Partial<typeof privacy>) => {
      const next = { ...privacy, ...patch };
      try {
        await api.updatePrivacy(next);
      } catch (error) {
        showToast(
          `That privacy setting was not saved: ${formatInvokeError(error)}`,
          "error",
        );
        return;
      }
      if (settings) {
        setSettings({ ...settings, privacy: next });
        showToast("Privacy settings saved.", "success");
        return;
      }
      // Stored by the wallet, but this screen has nothing to reflect it in yet,
      // so the control is about to spring back. Say that, rather than "saved".
      showToast(
        "Saved in the wallet, but this screen has not loaded your settings yet, so the switch may spring back. Reopen this screen to see the stored value.",
        "info",
      );
    },
    [privacy, settings, showToast],
  );

  const persistDustWhisper = useCallback(
    async (patch: Partial<DustWhisperSettings>) => {
      const current = resolveDustWhisper(settings?.dust_whisper, status?.dust_whisper);
      const next: DustWhisperSettings = { ...current, ...patch };
      if (next.enabled && !hasWhisperRelays(next)) {
        showToast(
          "Add a relay URL in More → DUST Whisper first. Somebody has to run a relay, and it can be you: docs/RUNNING-A-RELAY.md.",
          "error",
        );
        return;
      }
      try {
        await api.updateDustWhisper(next);
        if (settings) setSettings({ ...settings, dust_whisper: next });
        if (status) setStatus({ ...status, dust_whisper: next });
        showToast(
          next.enabled ? "DUST Whisper on for on-chain sends." : "DUST Whisper off.",
          "success",
        );
      } catch (e) {
        showToast(formatInvokeError(e), "error");
      }
    },
    [settings, status, showToast],
  );

  return {
    authScreen,
    setAuthScreen,
    status,
    settings,
    setSettings,
    balance,
    assets,
    fastPay,
    hubHealth,
    history,
    bills,
    platformSec,
    busy,
    setBusy,
    booting,
    refreshing,
    walletName,
    walletNameDraft,
    setWalletNameDraft,
    privacy,
    dustWhisper,
    watchOnly,
    refresh,
    loadWalletData,
    handlePullRefresh,
    handleLock,
    handleEnableFastPay,
    handleDisableFastPay,
    handleClearHistory,
    handleSaveWalletName,
    persistPrivacy,
    persistDustWhisper,
  };
}
