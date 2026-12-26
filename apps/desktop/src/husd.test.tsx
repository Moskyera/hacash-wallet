// @vitest-environment jsdom
import { act } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { PrivateNoticeSettings, PrivateNotices } from "./components/PrivateNotices";
import { balanceObserver } from "./walletSignals";
import { DesktopCopyProvider } from "./desktopCopy";
import { usePortfolio } from "./hooks/usePortfolio";
import type { WalletStatus } from "./api";
import { LocaleProvider } from "@hacash/wallet-ui";
import { api, type NativeAssetSendPreview, type PreparedOperationView, type TxRecord } from "./api";
import { emptyAssetTrends } from "./assetTrends";
import { click, mountComponent, settle, typeInto } from "./domHarness";
import BalanceOverview from "./components/BalanceOverview";
import NativeAssetSendPanel from "./components/NativeAssetSendPanel";
import ReceiveScreen from "./screens/ReceiveScreen";
import {
  formatHusdAmount, formatTxAmount, matchesHusdPreview, parseHusdAmount, splitNativeAssets,
} from "./husd";
import QRCode from "qrcode";

vi.mock("qrcode", () => ({ default: { toDataURL: vi.fn(async () => "data:image/png;base64,abc") } }));
vi.mock("./api", () => ({
  api: {
    queryNativeAssetMetadata: vi.fn(async () => { throw new Error("offline"); }),
    fetchAssetPrices: vi.fn(async () => { throw new Error("offline"); }),
    status: vi.fn(),
    nodeSupervisorStatus: vi.fn(),
    portfolioSamples: vi.fn(),
    previewSendNativeAsset: vi.fn(),
    prepareSendNativeAsset: vi.fn(),
    executePreparedNativeAsset: vi.fn(),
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
  network_mode: "mainnet", chain_id: 0, authorization_required: false, webauthn_required: false,
  expires_in_secs: 120, display: { title: "", summary: "", fields: [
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
    rail: "L1OnChain", tx_hash: "test", summary: "", pending: false,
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

const baseProps = {
  active: true, address: from, networkMode: "mainnet", mode: "HUSD", assets: [other, husd],
  busy: false, blocked: false, watchOnly: false, hideBalances: false, hideAddresses: false,
  setBusy: vi.fn(), nativeBioAvailable: false, onNotify: vi.fn(), onSent: vi.fn(async () => {}),
} as const;

describe("HUSD desktop", () => {
  it("renders a single exact card, with no price assumption or metadata request for HUSD", async () => {
    const assets = {
      hac_mei: 12345.25, hacd_count: 0, hacd_names: [], btc_wallet_satoshi: 0,
      btc_channel_satoshi: 0, native_assets: [other, husd],
    };
    const view = (hide: boolean, network: "mainnet" | "testnet") =>
      <LocaleProvider><BalanceOverview assets={assets} trends={emptyAssetTrends()}
        hideBalances={hide} networkMode={network} /></LocaleProvider>;
    const ui = mountComponent(view(false, "mainnet"));
    await settle();
    expect(ui.text()).toContain("12.500001");
    expect(ui.text()).toContain("12,345.25");
    expect(ui.text()).toContain("0.00000000");
    expect(ui.text()).toContain("Excluded from USD total");
    expect(ui.text()).not.toContain(husd.amount);
    expect(api.queryNativeAssetMetadata).not.toHaveBeenCalledWith("1027");
    ui.rerender(view(true, "mainnet"));
    expect(ui.html()).not.toContain("12.500001");
    expect(ui.html()).not.toContain("12,345.25");
    expect(ui.html()).not.toContain("0.00000000");
    ui.rerender(view(false, "testnet"));
    expect(ui.text()).not.toContain("HUSD");
    ui.unmount();
  });

  it("keeps the original decimal input, previews exact units, invalidates edits and sends via preparation", async () => {
    const ui = mountComponent(<NativeAssetSendPanel {...baseProps} />);
    typeInto(ui.input("#husd-recipient")!, to);
    typeInto(ui.input("#husd-amount")!, "12.5,0");
    expect(ui.input("#husd-amount")!.value).toBe("12.5,0");
    expect(ui.button("Preview")!.disabled).toBe(true);
    typeInto(ui.input("#husd-amount")!, "12,50");
    click(ui.button("Preview")!);
    await settle();
    expect(api.previewSendNativeAsset).toHaveBeenCalledWith(to, "1027", "12500000");
    expect(ui.text()).toContain("12.5 HUSD");
    expect(ui.text()).toContain("0.000144 HAC");
    typeInto(ui.input("#husd-amount")!, "12.50");
    expect(ui.button("Confirm")).toBeUndefined();
    click(ui.button("Preview")!);
    await settle();
    click(ui.button("Confirm")!);
    await settle();
    expect(api.prepareSendNativeAsset).toHaveBeenCalledWith(to, "1027", "12500000");
    expect(api.executePreparedNativeAsset).toHaveBeenCalledWith(prepared.id);
    expect(baseProps.onSent).toHaveBeenCalledOnce();
    ui.unmount();
  });

  it("uses only a recipient address from an address QR, rejecting a HAC request amount", async () => {
    const ui = mountComponent(<NativeAssetSendPanel {...baseProps} />);
    typeInto(ui.input("#husd-amount")!, "0.001");
    click(ui.button("Scan address QR")!);
    const paste = (value: string) => {
      const field = ui.container.querySelector("textarea")!;
      const setter = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, "value")!.set!;
      setter.call(field, value);
      field.dispatchEvent(new Event("input", { bubbles: true }));
    };
    act(() => paste(`hacash:${to}?amount=123`));
    click(ui.button("Use pasted code")!);
    await settle();
    expect(ui.input("#husd-recipient")!.value).toBe("");
    act(() => paste(to));
    click(ui.button("Use pasted code")!);
    await settle();
    expect(ui.input("#husd-recipient")!.value).toBe(to);
    expect(ui.input("#husd-amount")!.value).toBe("0.001");
    expect(api.previewSendNativeAsset).not.toHaveBeenCalled();
    ui.unmount();
  });

  it("falls back to the serial when a different asset claims the HUSD ticker", async () => {
    vi.mocked(api.queryNativeAssetMetadata).mockResolvedValueOnce({
      serial: "1025", ticket: "HUSD", name: "Other", decimal: 6, supply: "1",
      issuer: from, created_height: 1, created_tx: "tx", source: "test", display_only: true,
    });
    const ui = mountComponent(<NativeAssetSendPanel {...baseProps} mode="HIP20" />);
    await settle();
    expect(ui.text()).not.toContain("HUSD");
    expect(ui.text()).toContain("#1025");
    ui.unmount();
  });

  it("blocks changed fees, preserves privacy and keeps the raw selector separate", async () => {
    vi.mocked(api.prepareSendNativeAsset).mockResolvedValue({
      ...prepared, display: { ...prepared.display, fields: prepared.display.fields.slice(0, 3) },
    });
    const ui = mountComponent(<NativeAssetSendPanel {...baseProps} hideBalances hideAddresses />);
    expect(ui.text()).not.toContain("12.500001");
    expect(ui.button("Use max")).toBeUndefined();
    typeInto(ui.input("#husd-recipient")!, to);
    typeInto(ui.input("#husd-amount")!, "12.5");
    click(ui.button("Preview")!);
    await settle();
    expect(ui.text()).not.toContain(from);
    click(ui.button("Confirm")!);
    await settle();
    expect(api.executePreparedNativeAsset).not.toHaveBeenCalled();
    expect(baseProps.onNotify).toHaveBeenCalledWith(expect.stringContaining("fee changed"), "error");
    ui.rerender(<NativeAssetSendPanel {...baseProps} mode="HIP20" />);
    await settle();
    expect(ui.text()).toContain("#1025");
    expect(ui.text()).not.toContain("#1027");
    ui.rerender(<NativeAssetSendPanel {...baseProps} watchOnly />);
    expect(ui.button("Preview")).toBeUndefined();
    ui.rerender(<NativeAssetSendPanel {...baseProps} networkMode="testnet" />);
    expect(ui.text()).not.toContain("HUSD");
    ui.unmount();
  });

  it("encodes only the address, without a stale HAC amount, and conceals the QR in privacy mode", async () => {
    const view = (hide: boolean, network: "mainnet" | "testnet") =>
      <ReceiveScreen address={from} networkMode={network} hideAddresses={hide}
        clipboardSecs={15} busy={false} onCopyAddress={vi.fn()} onNotify={vi.fn()} />;
    const ui = mountComponent(view(false, "mainnet"));
    typeInto(ui.input('input[type="number"]')!, "55");
    click(ui.button("HUSD")!);
    await settle();
    expect(QRCode.toDataURL).toHaveBeenLastCalledWith(from, expect.any(Object));
    expect(ui.text()).toContain("HUSD #1027");
    expect(ui.html()).not.toContain("amount=55");
    ui.rerender(view(true, "mainnet"));
    expect(ui.html()).not.toContain(from);
    expect(ui.container.querySelector("img")).toBeNull();
    ui.rerender(view(false, "testnet"));
    await settle();
    expect(ui.button("HUSD")).toBeUndefined();
    ui.unmount();
  });
});

describe("portfolio tools", () => {
  const assets = {
    hac_mei: 7123.125, hacd_count: 4, hacd_names: [], btc_wallet_satoshi: 6,
    btc_channel_satoshi: 0, native_assets: [husd],
  };
  it("routes each asset, respects watch-only and removes all historical amounts when hidden", async () => {
    const onAsset = vi.fn();
    const onToggle = vi.fn();
    const now = Date.now();
    const samples = [10 * 86400, 2 * 86400, 7200, 3600].map((s, i) => ({
      at_ms: now - s * 1000, hac: 555.25 + i, hacd: 0, btc_sat: 0,
    }));
    const view = (hide: boolean, canSend: boolean) => (
      <LocaleProvider><BalanceOverview assets={assets} trends={emptyAssetTrends()} networkMode="mainnet"
        onAsset={onAsset} canSend={canSend} onToggleBalances={onToggle} hideBalances={hide}
        portfolioSeries={{ samples, retained: true }} /></LocaleProvider>
    );
    const ui = mountComponent(view(false, true));
    await settle();
    for (const asset of ["HAC", "HACD", "HUSD", "BTC"]) {
      for (const action of ["Send", "Receive"]) {
        click(ui.container.querySelector(`button[aria-label="${action} ${asset}"]`)!);
        expect(onAsset).toHaveBeenLastCalledWith(action.toLowerCase(), asset);
      }
    }
    const slider = () => ui.container.querySelector('[role="slider"]');
    expect(slider()?.getAttribute("aria-valuemax")).toBe("2");
    click(ui.button("7d")!);
    expect(slider()?.getAttribute("aria-valuemax")).toBe("3");
    click(ui.button("30d")!);
    expect(slider()?.getAttribute("aria-valuemax")).toBe("4");
    act(() => { slider()!.dispatchEvent(new KeyboardEvent("keydown", { key: "Home", bubbles: true })); });
    expect(slider()?.getAttribute("aria-valuetext")).toContain("555.25");
    click(ui.container.querySelector('button[aria-label="Hide balances"]')!);
    expect(onToggle).toHaveBeenCalledOnce();
    ui.rerender(view(true, false));
    expect(slider()).toBeNull();
    expect(ui.html()).not.toContain("555.25");
    expect(ui.html()).not.toContain("Send HUSD");
    expect(ui.html()).toContain("Receive HUSD");
    ui.unmount();
  });

  it("never persists an opted-out session, drops hidden readings and handles unavailable storage", async () => {
    const row = { at_ms: Date.now() - 3_600_000, hac: 13, hacd: 1, btc_sat: 7 };
    vi.mocked(api.portfolioSamples).mockResolvedValueOnce([row]).mockRejectedValueOnce(new Error("offline"));
    function Viewer({ enabled, hidden }: { enabled: boolean; hidden: boolean }) {
      const status = { address: from, locked: false, network_mode: "mainnet",
        privacy: { hide_balances: hidden, store_tx_history: enabled } } as WalletStatus;
      const series = usePortfolio(status, assets, 0);
      return <div>{series.retained ? "retained" : "session"} {series.samples.length}</div>;
    }
    const ui = mountComponent(<Viewer enabled={false} hidden={false} />);
    expect(ui.text()).toContain("session 1");
    expect(api.portfolioSamples).not.toHaveBeenCalled();
    ui.rerender(<Viewer enabled hidden={false} />);
    await settle();
    expect(ui.text()).toContain("retained 2");
    ui.rerender(<Viewer enabled hidden />);
    expect(ui.text()).toContain("session 0");
    expect(api.portfolioSamples).toHaveBeenCalledOnce();
    ui.rerender(<Viewer enabled hidden={false} />);
    await settle();
    expect(ui.text()).toContain("session 1");
    ui.unmount();
  });

  it("opens HUSD directly in Greek, and never carries the mainnet selection onto testnet", async () => {
    localStorage.setItem("hacash-wallet-locale", "el");
    const view = (network: "mainnet" | "testnet") =>
      <LocaleProvider><DesktopCopyProvider>
        <ReceiveScreen initialAsset="HUSD" address={from} networkMode={network} hideAddresses={false}
          clipboardSecs={15} busy={false} onCopyAddress={vi.fn()} onNotify={vi.fn()} />
        <NativeAssetSendPanel {...baseProps} networkMode={network} />
      </DesktopCopyProvider></LocaleProvider>;
    const ui = mountComponent(view("mainnet"));
    try {
      await settle();
      expect(ui.text()).toContain("Προεπισκόπηση μεταφοράς HUSD");
      expect(ui.text()).toContain("Αντιγραφή διεύθυνσης Hacash");
      expect(ui.text()).toContain("HUSD #1027");
      expect(QRCode.toDataURL).toHaveBeenLastCalledWith(from, expect.any(Object));
      ui.rerender(view("testnet"));
      await settle();
      expect(ui.text()).not.toContain("HUSD");
    } finally {
      ui.unmount();
      localStorage.removeItem("hacash-wallet-locale");
    }
  });
});

describe("private balance alerts", () => {
  const assets = {
    hac_mei: 4, hacd_count: 2, hacd_names: [], btc_wallet_satoshi: 900,
    btc_channel_satoshi: 100, native_assets: [husd], native_assets_available: true,
  };
  const raised = { ...assets, native_assets: [{ ...husd, amount: "12500002" }] };
  const status = {
    has_wallet: true, address: from, locked: false, node_url: "https://node.example",
    network_mode: "mainnet", privacy: { hide_balances: false }, seconds_until_lock: 120,
    hardware_signing_mode: "software",
  } as WalletStatus;

  it("requires repeat observations, with no rebounds, channel moves or unsupported HUSD", () => {
    const observe = balanceObserver("mainnet");
    expect(observe(assets, 0)).toBe(false);
    expect(observe({ ...assets, hac_mei: 0 }, 15000)).toBe(false);
    expect(observe({ ...assets, btc_wallet_satoshi: 1000, btc_channel_satoshi: 0 }, 30000)).toBe(false);
    expect(observe(assets, 45000)).toBe(false);
    expect(observe(raised, 60000)).toBe(false);
    expect(observe(raised, 62000)).toBe(false);
    expect(observe(raised, 75000)).toBe(true);
    expect(observe(raised, 90000)).toBe(false);
    expect(observe({ ...assets, native_assets_available: false }, 105000)).toBe(false);
    expect(observe(raised, 120000)).toBe(false);
    expect(observe({ ...raised, hac_mei: 19 }, 190000)).toBe(false);
    expect(observe({ ...raised, hac_mei: 19 }, 205000)).toBe(false);
    const testnet = balanceObserver("testnet");
    testnet(assets, 0);
    testnet(raised, 15000);
    expect(testnet(raised, 30000)).toBe(false);
  });

  it("rejects late confirmation after another account, network or endpoint takes over", async () => {
    const focus = vi.spyOn(document, "hasFocus").mockReturnValue(true);
    localStorage.setItem("hpay.privateNotices.v1", "payments");
    vi.useFakeTimers();
    const view = (reading: typeof assets, patch: Partial<WalletStatus> = {}) =>
      <PrivateNotices status={{ ...status, ...patch }} assets={reading} home refreshBalance={vi.fn()} />;
    const ui = mountComponent(view(assets));
    try {
      for (const patch of [{ address: to }, { network_mode: "testnet" } as const, { node_url: "https://new.example" }]) {
        let finish!: (value: WalletStatus) => void;
        vi.mocked(api.status).mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }));
        ui.rerender(view(assets));
        ui.rerender(view({ ...assets }));
        ui.rerender(view(raised));
        vi.advanceTimersByTime(15_000);
        ui.rerender(view({ ...raised }));
        ui.rerender(view(raised, patch));
        finish(status);
        await settle();
        expect(ui.container.querySelector('[role="status"]')).toBeNull();
      }
      expect(api.status).toHaveBeenCalledTimes(3);
    } finally {
      ui.unmount();
      vi.useRealTimers();
      focus.mockRestore();
      localStorage.clear();
    }
  });

  it("opts in explicitly, persists only the setting and forgets the event when locked", async () => {
    const focus = vi.spyOn(document, "hasFocus").mockReturnValue(true);
    vi.mocked(api.status).mockResolvedValue(status);
    vi.useFakeTimers();
    localStorage.clear();
    const refresh = vi.fn(async () => {});
    const render = (reading: typeof assets, patch: Partial<WalletStatus> = {}) => (
      <><PrivateNoticeSettings />
        <PrivateNotices status={{ ...status, ...patch }} assets={reading} home={false} refreshBalance={refresh}/>
      </>
    );
    const ui = mountComponent(render(assets));
    const tick = async () => { await act(async () => { await vi.advanceTimersByTimeAsync(15000); }); };
    try {
      await tick();
      expect(refresh).not.toHaveBeenCalled();
      expect(api.nodeSupervisorStatus).not.toHaveBeenCalled();
      click(ui.input('input[type="checkbox"]')!);
      expect(localStorage.length).toBe(1);
      expect(localStorage.getItem("hpay.privateNotices.v1")).toBe("payments");
      await tick();
      expect(refresh).toHaveBeenCalledOnce();
      ui.rerender(render({ ...assets }));
      await tick();
      ui.rerender(render(raised));
      expect(ui.container.querySelector('[role="status"]')).toBeNull();
      await tick();
      ui.rerender(render({ ...raised }));
      await settle();
      const notice = ui.container.querySelector('[role="status"]')!.textContent;
      expect(notice).toContain("Two readings");
      expect(notice).not.toContain("12.5");
      expect(notice).not.toContain(from);
      ui.rerender(render(raised, { locked: true }));
      expect(ui.container.querySelector('[role="status"]')).toBeNull();
      ui.rerender(render(raised));
      await tick();
      expect(ui.container.querySelector('[role="status"]')).toBeNull();
      const count = refresh.mock.calls.length;
      ui.rerender(render(raised, { privacy: { ...status.privacy, hide_balances: true } }));
      await tick();
      expect(refresh).toHaveBeenCalledTimes(count);
      click(ui.input('input[type="checkbox"]')!);
      expect(localStorage.length).toBe(0);
    } finally {
      ui.unmount();
      focus.mockRestore();
      vi.useRealTimers();
      localStorage.clear();
    }
  });
});
