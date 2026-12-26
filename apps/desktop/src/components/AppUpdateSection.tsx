import { useCallback, useEffect, useRef, useState } from "react";
import { api, type AppUpdateInfo } from "../api";
import pkg from "../../package.json";
import { useLocale } from "../locale";
import { useDesktopText } from "../desktopCopy";

const WALLET_VERSION = pkg.version;
const CHECK_PREFERENCE = "hpay.checkUpdatesOnUnlock";
const LAST_CHECK = "hpay.lastUpdateCheck";
const DAY = 24 * 60 * 60 * 1000;

function automaticChecksEnabled() {
  try { return localStorage.getItem(CHECK_PREFERENCE) === "yes"; }
  catch { return false; }
}

/** Metadata only, once per day on unlock after an explicit opt-in. */
export function useDesktopUpdateNotice(online: boolean, onInfo: (msg: string) => void) {
  const tr = useDesktopText();
  const notify = useRef(onInfo);
  notify.current = onInfo;
  useEffect(() => {
    if (!online || !automaticChecksEnabled()) return;
    let active = true;
    const timer = setTimeout(() => {
      if (!active || !automaticChecksEnabled()) return;
      try {
        const last = Number(localStorage.getItem(LAST_CHECK));
        const now = Date.now();
        if (last > 0 && last <= now && now - last < DAY) return;
        localStorage.setItem(LAST_CHECK, String(now));
      } catch { return; }
      void api.checkAppUpdate(WALLET_VERSION).then((offer) => {
        if (active && automaticChecksEnabled() && offer.status !== "up_to_date") {
          notify.current(tr(
            `HPAY ${offer.latest_version} is available. Review it in Settings.`,
            `Διατίθεται το HPAY ${offer.latest_version}. Δες την έκδοση στις Ρυθμίσεις.`,
          ));
        }
      }).catch(() => { /* An offline check must not interrupt an unlock. */ });
    }, 1000);
    return () => { active = false; clearTimeout(timer); };
  }, [online, tr]);
}

type Props = {
  online: boolean;
  onInfo?: (msg: string) => void;
  onError?: (msg: string) => void;
};

export default function AppUpdateSection({ online, onInfo, onError }: Props) {
  const { t } = useLocale();
  const tr = useDesktopText();
  const [automatic, setAutomatic] = useState(automaticChecksEnabled);
  const [info, setInfo] = useState<AppUpdateInfo | null>(null);
  const [checking, setChecking] = useState(false);
  const [updating, setUpdating] = useState(false);
  const [downloaded, setDownloaded] = useState(false);

  const check = useCallback(async () => {
    if (!online) return;
    setChecking(true);
    setInfo(null);
    setDownloaded(false);
    try {
      setInfo(await api.checkAppUpdate(WALLET_VERSION));
    } catch (error) {
      onError?.(String(error));
    } finally {
      setChecking(false);
    }
  }, [onError, online]);

  const handleUpdate = async () => {
    if (!online || info?.status !== "available_trusted" || info.target_os !== "windows") {
      onError?.(t("update.unsupportedNote"));
      return;
    }

    setUpdating(true);
    try {
      if (!downloaded) {
        onInfo?.(t("update.downloadingVerifying"));
        await api.downloadAppUpdate(info.offer_id);
        setDownloaded(true);
        return;
      }
      onInfo?.(t("update.openingVerifiedInstaller"));
      await api.installDesktopUpdate(info.offer_id);
    } catch (error) {
      onError?.(String(error));
    } finally {
      setUpdating(false);
    }
  };

  const releasePage = info?.release_page;
  const platformLabel = info ? `${info.target_os} ${info.target_arch}` : "";
  const installer = info?.status === "available_trusted" && info.target_os === "windows" ? info : null;

  return (
    <div className="app-update-section">
      <h3>{t("update.title")}</h3>
      <p className="muted">
        {t("update.installed")}: <strong>v{WALLET_VERSION}</strong>
        {info ? (
          <>
            {" | "}{t("update.latest")}: <strong>{info.latest_version}</strong>
          </>
        ) : null}
      </p>

      <label className="check-row">
        <input type="checkbox" checked={automatic} disabled={!online && !automatic}
          onChange={(event) => {
            const enabled = event.target.checked;
            try {
              localStorage.setItem(CHECK_PREFERENCE, enabled ? "yes" : "no");
              setAutomatic(enabled);
            } catch {
              onError?.(tr("Could not save your update preference.", "Δεν αποθηκεύτηκε η προτίμηση ενημερώσεων."));
            }
          }} />
        {tr("Check GitHub for updates on unlock, at most once a day.",
            "Έλεγχος για ενημερώσεις στο GitHub κατά το ξεκλείδωμα, έως μία φορά την ημέρα.")}
      </label>
      {!online ? (
        <p className="muted">{tr("Update checks require an online wallet.", "Ο έλεγχος ενημερώσεων απαιτεί συνδεδεμένο πορτοφόλι.")}</p>
      ) : info === null ? (
        <p className="muted">{t("update.notChecked")}</p>
      ) : info.status === "available_trusted" ? (
        <p className="update-available">{t("update.trustedAvailable", { platform: platformLabel })}</p>
      ) : info.status === "available_manual" ? (
        <p className="update-available">{t("update.manualAvailable", { platform: platformLabel })}</p>
      ) : info.status === "available_untrusted" ? (
        <p className="update-error">{t("update.untrustedAvailable", { platform: platformLabel })}</p>
      ) : (
        <p className="muted">{t("update.upToDate", { platform: platformLabel })}</p>
      )}

      {online && installer && (
        <p className="small-note" role="status">
          <strong>{installer.asset_name.endsWith("-full-setup.exe") ? "Full" : "Light"}</strong>
          {" · "}{(installer.download_size / 1048576).toFixed(1)} MiB
          {" · "}<code>{installer.asset_name}</code>
          {downloaded && <><br/>{tr(
            "SHA-256 and publisher verified. Opening the installer closes HPAY and stops its managed node.",
            "Επαληθεύτηκαν το SHA-256 και ο εκδότης. Το άνοιγμα του προγράμματος εγκατάστασης κλείνει το HPAY και διακόπτει τον κόμβο που διαχειρίζεται.",
          )}</>}
        </p>
      )}
      <div className="actions-row">
        <button type="button" disabled={!online || checking || updating} onClick={() => void check()}>
          {checking ? t("update.checking") : info ? t("update.checkAgain") : t("update.check")}
        </button>
        {online && installer ? (
          <button key={downloaded ? "install" : "download"} type="button" className="primary" disabled={updating} onClick={() => void handleUpdate()}>
            {updating
              ? downloaded
                ? t("update.openingVerifiedInstaller")
                : t("update.downloadingVerifying")
              : downloaded
                ? t("update.openVerifiedInstaller")
                : t("update.downloadVerifyInstaller")}
          </button>
        ) : null}
        {online && releasePage ? (
          <button
            type="button"
            disabled={updating}
            onClick={() => {
              void import("@tauri-apps/plugin-shell")
                .then(({ open }) => open(releasePage))
                .catch((error) => onError?.(String(error)));
            }}
          >
            {t("update.openReleasePage")}
          </button>
        ) : null}
      </div>

      {info?.target_os === "linux" ? (
        <p className="muted small-note">
          {t("update.linuxManualNote")}
        </p>
      ) : info?.target_os === "windows" && info.status === "available_manual" ? (
        <p className="muted small-note">{tr(
          "This build cannot verify a Windows publisher automatically. Review the official release and verify the installer before opening it.",
          "Αυτή η έκδοση δεν επαληθεύει αυτόματα τον εκδότη των Windows. Δες την επίσημη έκδοση και επαλήθευσε το αρχείο πριν το ανοίξεις.",
        )}</p>
      ) : info?.target_os === "windows" ? (
        <p className="muted small-note">
          {t("update.windowsTrustNote")}
        </p>
      ) : info ? (
        <p className="muted small-note">
          {t("update.unsupportedNote")}
        </p>
      ) : null}

      {info?.release_notes ? (
        <details className="update-notes">
          <summary>{t("update.releaseNotes")}</summary>
          <pre>{info.release_notes}</pre>
        </details>
      ) : null}
    </div>
  );
}
