// @vitest-environment jsdom
import { act } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, type AppUpdateInfo } from "../api";
import { click, mountComponent, settle } from "../domHarness";
import AppUpdateSection, { useDesktopUpdateNotice } from "./AppUpdateSection";

vi.mock("../locale", () => ({ useLocale: () => ({ t: (key: string) => key }) }));
vi.mock("../api", () => ({
  api: { checkAppUpdate: vi.fn(), downloadAppUpdate: vi.fn(), installDesktopUpdate: vi.fn() },
}));

const release = {
  current_version: "1.1.0", latest_version: "1.3.0", release_notes: null,
  release_page: "https://github.com/Moskyera/hpay/releases/tag/v1.3.0",
  target_os: "windows", target_arch: "x64",
};
const trusted: AppUpdateInfo = {
  ...release,
  status: "available_trusted", offer_id: "full-offer",
  asset_name: "hacash-wallet-desktop-v1.3.0-x64-full-setup.exe", download_size: 10485760,
};

describe("desktop update consent", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    localStorage.clear();
    vi.mocked(api.checkAppUpdate).mockResolvedValue(trusted);
  });
  afterEach(() => {
    localStorage.clear();
    vi.useRealTimers();
  });

  it("verifies the selected edition before offering a separate install action", async () => {
    const view = mountComponent(<AppUpdateSection online />);
    expect(api.checkAppUpdate).not.toHaveBeenCalled();
    click(view.button("update.check")!);
    await settle();
    expect(view.text()).toContain("Full · 10.0 MiB");
    expect(api.downloadAppUpdate).not.toHaveBeenCalled();
    expect(view.button("update.openVerifiedInstaller")).toBeUndefined();
    click(view.button("update.downloadVerifyInstaller")!);
    await settle();
    expect(api.downloadAppUpdate).toHaveBeenCalledWith(trusted.offer_id);
    expect(view.text()).toContain("SHA-256 and publisher verified");
    expect(api.installDesktopUpdate).not.toHaveBeenCalled();
    click(view.button("update.openVerifiedInstaller")!);
    await settle();
    expect(api.installDesktopUpdate).toHaveBeenCalledWith(trusted.offer_id);
    view.unmount();
  });

  it("never offers to open a failed download", async () => {
    vi.mocked(api.downloadAppUpdate).mockRejectedValue(new Error("publisher mismatch"));
    const error = vi.fn();
    const view = mountComponent(<AppUpdateSection online onError={error} />);
    click(view.button("update.check")!);
    await settle();
    click(view.button("update.downloadVerifyInstaller")!);
    await settle();
    expect(error).toHaveBeenCalledWith(expect.stringContaining("publisher mismatch"));
    expect(view.button("update.openVerifiedInstaller")).toBeUndefined();
    expect(api.installDesktopUpdate).not.toHaveBeenCalled();
    view.unmount();
  });

  it.each(["available_manual", "available_untrusted"] as const)("keeps %s manual", async (status) => {
    vi.mocked(api.checkAppUpdate).mockResolvedValue({ ...release, status });
    const view = mountComponent(<AppUpdateSection online />);
    click(view.button("update.check")!);
    await settle();
    expect(view.button("update.openReleasePage")).toBeDefined();
    expect(view.button("update.downloadVerifyInstaller")).toBeUndefined();
    expect(view.button("update.openVerifiedInstaller")).toBeUndefined();
    view.unmount();
  });

  it("only requests metadata once per day on an opted-in online unlock", async () => {
    vi.useFakeTimers();
    const onInfo = vi.fn();
    function Unlock({ online }: { online: boolean }) {
      useDesktopUpdateNotice(online, onInfo);
      return null;
    }
    const unlock = async (online: boolean) => {
      const session = mountComponent(<Unlock online={online} />);
      await act(async () => { await vi.advanceTimersByTimeAsync(1100); });
      session.unmount();
    };
    await unlock(true);
    const settings = mountComponent(<AppUpdateSection online={false} />);
    expect(settings.button("update.check")?.disabled).toBe(true);
    expect(settings.input('input[type="checkbox"]')?.disabled).toBe(true);
    settings.rerender(<AppUpdateSection online />);
    click(settings.input('input[type="checkbox"]')!);
    await unlock(false);
    expect(api.checkAppUpdate).not.toHaveBeenCalled();
    await unlock(true);
    await unlock(true);
    expect(api.checkAppUpdate).toHaveBeenCalledTimes(1);
    expect(onInfo).toHaveBeenCalledWith(expect.stringContaining(release.latest_version));
    await vi.advanceTimersByTimeAsync(24 * 60 * 60 * 1000);
    await unlock(true);
    expect(api.checkAppUpdate).toHaveBeenCalledTimes(2);
    click(settings.input('input[type="checkbox"]')!);
    await vi.advanceTimersByTimeAsync(24 * 60 * 60 * 1000);
    await unlock(true);
    expect(api.checkAppUpdate).toHaveBeenCalledTimes(2);
    expect(api.downloadAppUpdate).not.toHaveBeenCalled();
    expect(api.installDesktopUpdate).not.toHaveBeenCalled();
    settings.unmount();
  });
});
