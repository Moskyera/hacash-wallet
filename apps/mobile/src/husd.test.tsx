// @vitest-environment jsdom
import { act, type ReactElement } from "react";
import type { ChainHistoryPage } from "./api";
import ChainHistory from "./components/ChainHistory";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LocaleProvider } from "@hacash/wallet-ui";
import { api, type NativeAssetSendPreview, type PreparedOperationView, type TxRecord } from "./api";
import { useWalletSession } from "./hooks/useWalletSession";
import { DEFAULT_PRIVACY } from "./privacy";
import type { AssetSummary, WalletStatus, WalletSettings } from "./api";
import PreparedOperationConfirm from "./components/PreparedOperationConfirm";
import { click, mountComponent, settle, typeInto } from "./domHarness";
import BalanceOverview from "./components/BalanceOverview";
import NativeAssetSendPanel from "./components/NativeAssetSendPanel";
import ReceiveTab from "./screens/ReceiveTab";
import {
  formatHusdAmount, formatTxAmount, husdSendNotice, matchesHusdPreview, parseHusdAmount, splitNativeAssets,
} from "./husd";
import QRCode from "qrcode";

vi.mock("qrcode", () => ({ default: { toDataURL: vi.fn(async () => "data:image/png;base64,abc") } }));
const camera = vi.hoisted(() => ({ start: vi.fn(), stop: vi.fn(), clear: vi.fn() }));
vi.mock("html5-qrcode/esm/index.js", () => ({ Html5Qrcode: class {
  start = camera.start;
  stop = camera.stop;
  clear = camera.clear;
} }));
vi.mock("./api", () => ({
  api: {
    queryNativeAssetMetadata: vi.fn(async () => { throw new Error("offline"); }),
    fetchAssetPrices: vi.fn(async () => { throw new Error("offline"); }),
    previewSendNativeAsset: vi.fn(),
    prepareSendNativeAsset: vi.fn(),
    executePreparedNativeAsset: vi.fn(), confirmBiometric: vi.fn(),
    status: vi.fn(), getSettings: vi.fn(), platformSecurity: vi.fn(), assetSummary: vi.fn(),
    fastPayStatus: vi.fn(), txHistory: vi.fn(), chainHistory: vi.fn(), listBillSummaries: vi.fn(),
  },
}));

const other = { serial: "1025", amount: "20" };
const husd = { serial: "1027", amount: "12500001" };
const from = "1" + "A".repeat(33);
const to = "1" + "B".repeat(33);
const preview: NativeAssetSendPreview = {
  from, to, serial: "1027", amount: "12500000", owned_amount: husd.amount,
  fee_mei: 0.000144, fee_wire: "0.000144", hip23: { ok: true, errors: [], warnings: [] }, summary: "",
};
const prepared: PreparedOperationView = {
  id: "local-test", digest: "", kind: "native_asset", wallet_address: from,
  network_mode: "mainnet", chain_id: 0, authorization_required: true, webauthn_required: false,
  expires_in_secs: 120, display: { title: "Confirm HUSD", summary: "", fields: [
    { label: "Asset serial", value: "1027" }, { label: "Amount", value: preview.amount },
    { label: "Recipient", value: to }, { label: "Network fee", value: preview.fee_wire },
    { label: "HUSD amount", value: "12.5" },
  ] },
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(api.previewSendNativeAsset).mockResolvedValue(preview);
  vi.mocked(api.prepareSendNativeAsset).mockResolvedValue(prepared);
  vi.mocked(api.executePreparedNativeAsset).mockResolvedValue({
    rail: "L1OnChain", tx_hash: "test-hash", summary: "", pending: true,
  });
});

describe("HUSD units and identity", () => {
  it("uses decimal strings down to one atomic unit and above Number.MAX_SAFE_INTEGER", () => {
    for (const [human, raw] of [
      ["12.50", "12500000"], ["12,50", "12500000"], ["1", "1000000"],
      ["0.000001", "1"], ["9007199254.740993", "9007199254740993"],
      ["2305843009213.693951", "2305843009213693951"],
    ]) {
      expect(parseHusdAmount(human)).toBe(raw);
      expect(parseHusdAmount(formatHusdAmount(raw))).toBe(raw);
    }
    expect(formatHusdAmount("0")).toBe("0");
    expect(formatHusdAmount("18446744073709551615")).toBe("18446744073709.551615");
    expect(formatHusdAmount("12500001")).toBe("12.500001");
  });

  it("rejects malformed, ambiguous, zero and overflowing inputs without stripping characters", () => {
    for (const invalid of ["", "0", "0.000000", "01", ".5", "1.", "12.1234567", "1,23.45",
      "1.2.3", "1 000", "-3", "+5", "1e2", "12 HAC", "2305843009213.693952", "18446744073709.551616"]) {
      expect(parseHusdAmount(invalid)).toBeNull();
    }
  });

  it("partitions only valid mainnet balances and distinguishes zero from unavailable", () => {
    expect(splitNativeAssets([other, husd], "mainnet")).toEqual({ husd: husd.amount, others: [other] });
    expect(splitNativeAssets([husd], "testnet")).toEqual({ husd: null, others: [husd] });
    expect(splitNativeAssets([husd]).husd).toBeNull();
    expect(splitNativeAssets(undefined, "mainnet").husd).toBeNull();
    expect(splitNativeAssets([husd, husd], "mainnet").husd).toBeNull();
    expect(splitNativeAssets([other], "mainnet").husd).toBe("0");
  });

  it("formats structured history only on the correct network and masks hidden values", () => {
    const tx = { asset_serial: "1027", asset_amount: husd.amount, network_mode: "mainnet" } as TxRecord;
    expect(formatTxAmount(tx, false, "mainnet")).toBe("12.500001 HUSD");
    expect(formatTxAmount(tx, true, "mainnet")).toBe("••••");
    expect(formatTxAmount(tx, false, "testnet")).not.toContain("HUSD");
    expect(formatTxAmount({ ...tx, network_mode: null }, false, "mainnet")).not.toContain("HUSD");
    expect(formatTxAmount({ amount_mei: 2 } as TxRecord, false, "mainnet")).toBe("2 HAC");
  });

  it("binds the review to the prepared amount, serial, fee, recipient, wallet and network", () => {
    expect(matchesHusdPreview(prepared, preview)).toBe(true);
    for (const change of [{ network_mode: "testnet" }, { chain_id: 1 }, { kind: "hac_l1" }, { wallet_address: "other" }]) {
      expect(matchesHusdPreview({ ...prepared, ...change }, preview)).toBe(false);
    }
    for (const field of prepared.display.fields) {
      const fields = prepared.display.fields.map((item) => item === field ? { ...item, value: "2" } : item);
      expect(matchesHusdPreview({ ...prepared, display: { ...prepared.display, fields } }, preview)).toBe(false);
    }
  });
});

const status = {
  has_wallet: true, locked: false, network_mode: "mainnet", hardware_signing_mode: "software",
  security_profile: "balanced", signing_available: true, watch_only: false, address: from,
  node_url: "https://node.hacash.org", privacy: DEFAULT_PRIVACY,
} as WalletStatus;
const settings = { biometric_send_enabled: true, privacy: DEFAULT_PRIVACY } as WalletSettings;
const platformSec = { native_biometric_available: true, platform: "android" };
const assets = {
  hac_mei: 1223, hacd_names: [], hacd_count: 0, btc_wallet_satoshi: 0, btc_channel_satoshi: 0,
  native_assets: [husd],
} as AssetSummary;
const onToast = vi.fn();
const onRefresh = vi.fn(async () => {});
const baseProps = {
  mode: "HUSD", status, assets: [husd], busy: false, setBusy: vi.fn(), settings,
  platformSec, hideAddresses: false, hideBalances: false, onToast, onRefresh,
} as const;

let ui: ReturnType<typeof mountComponent> | undefined;
afterEach(() => {
  ui?.unmount();
  ui = undefined;
  vi.useRealTimers();
});

const localized = (content: ReactElement) => <LocaleProvider>{content}</LocaleProvider>;

async function reviewPayment(props = {}) {
  const panel = mountComponent(localized(<><NativeAssetSendPanel {...baseProps} {...props} /><PreparedOperationConfirm /></>));
  ui = panel;
  typeInto(panel.input("#husd-recipient")!, to);
  typeInto(panel.input("#husd-amount")!, "12,50");
  click(panel.button("Preview HUSD")!);
  await settle();
  return panel;
}

describe("HUSD on Android", () => {
  it("uses one exact balance and direct shortcuts, without querying metadata or including HUSD in USD", async () => {
    const onSendHusd = vi.fn();
    const onReceiveHusd = vi.fn();
    const dashboard = (hidden: boolean, mainnet = true) => (
      <LocaleProvider>
        <BalanceOverview assets={assets} networkMode={mainnet ? "mainnet" : "testnet"} hideBalances={hidden}
          onSendHusd={onSendHusd} onReceiveHusd={onReceiveHusd} />
      </LocaleProvider>
    );
    ui = mountComponent(dashboard(false));
    await settle();
    expect(ui.text().match(/12\.500001/g)).toHaveLength(1);
    expect(ui.text()).toContain("Excluded from USD total");
    expect(api.queryNativeAssetMetadata).not.toHaveBeenCalled();
    click(ui.container.querySelector('[aria-label="Send HUSD"]')!);
    click(ui.container.querySelector('[aria-label="Receive HUSD"]')!);
    expect(onSendHusd).toHaveBeenCalledOnce();
    expect(onReceiveHusd).toHaveBeenCalledOnce();
    ui.rerender(dashboard(true));
    expect(ui.html()).not.toContain("12.500001");
    ui.rerender(dashboard(false, false));
    expect(ui.html()).not.toContain("HUSD");
  });

  it("encodes only the address, never the existing HAC request, and obeys address privacy", async () => {
    const receive = (hidden: boolean, mainnet = true) => localized(
      <ReceiveTab address={from} mainnet={mainnet} asset="HUSD" setAsset={vi.fn()} receiveAmount="55"
        setReceiveAmount={vi.fn()} hideAddresses={hidden} clipboardSecs={15} onToast={onToast}
        onCopyAddress={vi.fn()} onShare={vi.fn()} />
    );
    ui = mountComponent(receive(false));
    await settle();
    expect(QRCode.toDataURL).toHaveBeenCalledWith(from, expect.anything());
    expect(ui.container.querySelector("img")).not.toBeNull();
    expect(ui.text()).toContain("#1027");
    ui.rerender(receive(true));
    expect(ui.html()).not.toContain(from);
    expect(ui.container.querySelector("img")).toBeNull();
    expect(ui.button("Copy")).toBeUndefined();
    ui.rerender(receive(false, false));
    expect(ui.html()).not.toContain("HUSD");
    expect(QRCode.toDataURL).toHaveBeenCalledOnce();
  });

  it("rejects foreign payment parameters, scans address-only input and preserves exact local amounts", () => {
    ui = mountComponent(localized(<NativeAssetSendPanel {...baseProps} />));
    click(ui.button("Max")!);
    expect(ui.input("#husd-amount")?.value).toBe("12.500001");
    click(ui.button("Scan address QR")!);
    const paste = ui.input('input[placeholder="Paste Hacash address"]')!;
    typeInto(paste, "hacash:" + to + "?amount=10");
    click(ui.button("Use address")!);
    expect(onToast).toHaveBeenCalledWith(expect.stringContaining("without an amount"), "error");
    expect(ui.input("#husd-recipient")?.value).toBe("");
    typeInto(paste, to);
    click(ui.button("Use address")!);
    expect(ui.input("#husd-recipient")?.value).toBe(to);
    expect(ui.button("Preview HUSD")?.disabled).toBe(false);
    for (const invalid of ["12,50.0", "13", "0.0000001", "3 000", "0"]) {
      typeInto(ui.input("#husd-amount")!, invalid);
      expect(ui.input("#husd-amount")?.value).toBe(invalid);
      expect(ui.button("Preview HUSD")?.disabled).toBe(true);
    }
    expect(api.previewSendNativeAsset).not.toHaveBeenCalled();
  });

  it("never exposes mainnet HUSD in the raw amount form or submits it on testnet", () => {
    ui = mountComponent(localized(<NativeAssetSendPanel {...baseProps} mode="HIP20" />));
    expect(ui.input("input")).toBeNull();
    ui.rerender(localized(<NativeAssetSendPanel {...baseProps} status={{ ...status, network_mode: "testnet" }} />));
    expect(ui.html()).toBe("");
  });

  it("only starts on request and releases the scanner once when a successful scan closes it", async () => {
    ui = mountComponent(localized(<NativeAssetSendPanel {...baseProps} />));
    click(ui.button("Scan address QR")!);
    expect(camera.start).not.toHaveBeenCalled();
    click(ui.button("Open camera")!);
    await settle();
    const decoded = camera.start.mock.calls[0][2];
    act(() => decoded(to));
    await settle();
    expect(ui.input("#husd-recipient")?.value).toBe(to);
    expect(camera.stop).toHaveBeenCalledOnce();
    expect(camera.clear).toHaveBeenCalledOnce();
  });

  it("requires an unlocked, signable mainnet wallet with Android biometrics", () => {
    expect(husdSendNotice(status, settings, platformSec)).toBeNull();
    for (const changed of [{ locked: true }, { network_mode: "testnet" }, { watch_only: true },
      { hardware_signing_mode: "airgap_only" }, { hardware_signing_mode: "webauthn_gate" },
      { security_profile: "paranoid" }, { signing_available: false }, { node_url: "http://example.org" }] as const) {
      expect(husdSendNotice({ ...status, ...changed }, settings, platformSec)).toBeTruthy();
    }
    expect(husdSendNotice(status, { ...settings, biometric_send_enabled: false }, platformSec)).toBeTruthy();
    expect(husdSendNotice(status, settings, { ...platformSec, native_biometric_available: false })).toBeTruthy();
    expect(husdSendNotice(status, settings, null)).toBeTruthy();
  });

  it("previews the HAC fee, requires the core approval sheet and authenticates the exact operation", async () => {
    const panel = await reviewPayment({ hideAddresses: true, hideBalances: true });
    expect(api.previewSendNativeAsset).toHaveBeenCalledWith(to, "1027", "12500000");
    expect(panel.text()).toContain("12.5 HUSD");
    expect(panel.text()).toContain("0.000144 HAC");
    expect(panel.text()).not.toContain(from);
    expect(panel.text()).not.toContain(to);
    expect(api.prepareSendNativeAsset).not.toHaveBeenCalled();
    click(panel.button("Continue to approval")!);
    await settle();
    expect(api.prepareSendNativeAsset).toHaveBeenCalledWith(to, "1027", "12500000");
    expect(panel.text()).toContain("Confirm HUSD");
    expect(api.confirmBiometric).not.toHaveBeenCalled();
    expect(api.executePreparedNativeAsset).not.toHaveBeenCalled();
    click(panel.button("Approve")!);
    await settle();
    expect(api.confirmBiometric).toHaveBeenCalledWith(prepared.id);
    expect(api.executePreparedNativeAsset).toHaveBeenCalledWith(prepared.id);
    expect(api.executePreparedNativeAsset).toHaveBeenCalledOnce();
    expect(onRefresh).toHaveBeenCalledOnce();
    expect(onToast).toHaveBeenCalledWith("HUSD transfer submitted · awaiting confirmation", "success");
    expect(panel.input("#husd-amount")?.value).toBe("");
    expect(panel.input("#husd-recipient")?.value).toBe("");
    expect(panel.button("Max")).toBeUndefined();
    expect(panel.text()).not.toContain("12.500001");
  });

  it("returns to the form without signing when cancelled", async () => {
    const panel = await reviewPayment();
    click(panel.button("Continue to approval")!);
    await settle();
    click(panel.button("Cancel")!);
    await settle();
    expect(api.confirmBiometric).not.toHaveBeenCalled();
    expect(api.executePreparedNativeAsset).not.toHaveBeenCalled();
    expect(panel.input("#husd-amount")?.value).toBe("12,50");
    expect(onToast).toHaveBeenCalledWith(expect.stringMatching(/cancelled/), "error");
  });

  it("never executes on biometric rejection", async () => {
    vi.mocked(api.confirmBiometric).mockRejectedValueOnce(new Error("Biometric declined"));
    const panel = await reviewPayment();
    click(panel.button("Continue to approval")!);
    await settle();
    click(panel.button("Approve")!);
    await settle();
    expect(api.confirmBiometric).toHaveBeenCalledOnce();
    expect(api.executePreparedNativeAsset).not.toHaveBeenCalled();
  });

  it.each([{ chain_id: 1 }, { authorization_required: false }, { webauthn_required: true },
    { display: { ...prepared.display, fields: prepared.display.fields.filter((f) => f.label !== "Network fee") } },
  ])("rejects unexpected prepared details before confirmation (%o)", async (change) => {
    vi.mocked(api.prepareSendNativeAsset).mockResolvedValueOnce({ ...prepared, ...change });
    const panel = await reviewPayment();
    click(panel.button("Continue to approval")!);
    await settle();
    expect(panel.button("Approve")).toBeUndefined();
    expect(onToast).toHaveBeenCalledWith(expect.any(String), "error");
    expect(api.confirmBiometric).not.toHaveBeenCalled();
    expect(api.executePreparedNativeAsset).not.toHaveBeenCalled();
  });

  it("stops a preview returning another amount before preparation", async () => {
    vi.mocked(api.previewSendNativeAsset).mockResolvedValueOnce({ ...preview, amount: "1" });
    const panel = await reviewPayment();
    expect(panel.button("Continue to approval")).toBeUndefined();
    expect(onToast).toHaveBeenCalledWith(expect.stringContaining("preview differs"), "error");
    expect(api.prepareSendNativeAsset).not.toHaveBeenCalled();
  });
});

describe("manual transfer scans", () => {
  const page: ChainHistoryPage = {
    upper: 100, lower: 81, next: { height: 80, position: 0, anchor: "a".repeat(64) },
    transfers: [{
      tx: "b".repeat(64), peer: to, asset: "HUSD #1027", quantity: "9007199254.740993",
      height: 97, flow: "received", time: 1735689600,
    }],
  };
  const scanner = (wallet = status, privacy = DEFAULT_PRIVACY) => localized(
    <ChainHistory status={wallet} privacy={privacy} busy={false} />,
  );

  it("uses only the selected node on explicit requests, follows the cursor, and keeps no local copy", async () => {
    vi.mocked(api.chainHistory).mockResolvedValueOnce(page).mockResolvedValueOnce({
      ...page, upper: 80, lower: 61, next: null, transfers: [],
    });
    ui = mountComponent(scanner({ ...status, watch_only: true }));
    expect(api.chainHistory).not.toHaveBeenCalled();
    click(ui.button("Scan latest")!);
    await settle();
    expect(api.chainHistory).toHaveBeenCalledWith(null);
    expect(ui.text()).toContain("Received");
    expect(ui.text()).toContain("9007199254.740993 HUSD #1027");
    expect(ui.text()).toContain(to);
    click(ui.button("Scan older")!);
    await settle();
    expect(api.chainHistory).toHaveBeenCalledWith(page.next);
    expect(ui.button("Scan older")).toBeUndefined();
    expect(ui.text()).toContain("80 → 61");
    click(ui.button("Dismiss")!);
    expect(ui.text()).not.toContain("80 → 61");
  });

  it("masks sensitive fields, discards stale pages and never queries from an offline vault", async () => {
    vi.mocked(api.chainHistory).mockResolvedValue(page);
    ui = mountComponent(scanner(status, { ...DEFAULT_PRIVACY, hide_balances: true, hide_addresses: true }));
    click(ui.button("Scan latest")!);
    await settle();
    expect(ui.text()).toContain("Received");
    expect(ui.html()).not.toContain("9007199254.740993");
    expect(ui.html()).not.toContain(to);
    expect(ui.html()).not.toContain(page.transfers[0].tx);
    ui.rerender(scanner({ ...status, address: to }));
    expect(ui.text()).not.toContain("Received");
    click(ui.button("Scan latest")!);
    ui.rerender(scanner({ ...status, network_mode: "testnet" }));
    await settle();
    expect(ui.text()).not.toContain("HUSD");
    ui.rerender(scanner({ ...status, hardware_signing_mode: "airgap_only" }));
    expect(ui.buttons()).toHaveLength(0);
  });

  it("drops outdated history after a cursor error", async () => {
    vi.mocked(api.chainHistory).mockResolvedValueOnce(page).mockRejectedValueOnce(new Error("stale"));
    ui = mountComponent(scanner());
    click(ui.button("Scan latest")!);
    await settle();
    click(ui.button("Scan older")!);
    await settle();
    expect(ui.text()).toContain("incomplete");
    expect(ui.text()).not.toContain("Received");
    expect(ui.button("Scan older")).toBeUndefined();
  });

  it("offers Greek HUSD transfers and chain scans", () => {
    localStorage.setItem("hacash-wallet-locale", "el");
    try {
      ui = mountComponent(localized(<NativeAssetSendPanel {...baseProps} />));
      expect(ui.text()).toContain("Ποσό σε HUSD");
      ui.rerender(scanner());
      expect(ui.text()).toContain("Έλεγχος πρόσφατων μπλοκ");
    } finally {
      localStorage.removeItem("hacash-wallet-locale");
    }
  });
});

describe("pending native transfers", () => {
  const pending: TxRecord = {
    tx_hash: "test", from, to, timestamp: "2026-01-01", amount_mei: 0, rail: "L1OnChain",
    summary: "", status: "pending", asset_serial: "1027", asset_amount: preview.amount, network_mode: "mainnet",
  };
  function Probe() {
    const session = useWalletSession(onToast);
    return <p>{session.history[0]?.status}|{session.assets?.native_assets?.[0]?.amount}</p>;
  }
  beforeEach(() => {
    vi.useFakeTimers();
    vi.mocked(api.status).mockResolvedValue(status);
    vi.mocked(api.getSettings).mockResolvedValue(settings);
    vi.mocked(api.platformSecurity).mockResolvedValue(platformSec);
    vi.mocked(api.assetSummary).mockResolvedValue(assets);
    vi.mocked(api.txHistory).mockResolvedValue([pending]);
  });

  it("refreshes the balance once on confirmation and then stops polling history", async () => {
    ui = mountComponent(<Probe />);
    await settle();
    expect(ui.text()).toBe("pending|12500001");
    vi.mocked(api.txHistory).mockResolvedValue([{ ...pending, status: "confirmed" }]);
    vi.mocked(api.assetSummary).mockResolvedValue({ ...assets, native_assets: [{ ...husd, amount: "1" }] });
    await act(async () => { await vi.advanceTimersByTimeAsync(15000); });
    expect(ui.text()).toBe("confirmed|1");
    await act(async () => { await vi.advanceTimersByTimeAsync(30000); });
    expect(api.txHistory).toHaveBeenCalledTimes(2);
    expect(api.assetSummary).toHaveBeenCalledTimes(2);
    expect(api.executePreparedNativeAsset).not.toHaveBeenCalled();
  });

  it("does not keep polling when history is disabled", async () => {
    vi.mocked(api.getSettings).mockResolvedValue({
      ...settings, privacy: { ...DEFAULT_PRIVACY, store_tx_history: false },
    });
    ui = mountComponent(<Probe />);
    await settle();
    await act(async () => { await vi.advanceTimersByTimeAsync(30000); });
    expect(api.txHistory).toHaveBeenCalledOnce();
  });
});
