import {
  HowItWorksPrompt,
  officialNodePlaintextDisclosure,
  plainSendBlockedNotice,
} from "@hacash/wallet-ui";
import { open } from "@tauri-apps/plugin-shell";

import type { AssetSummary, PrivacySettings, TxRecord, WalletStatus } from "../api";
import type { AssetTrendHistory } from "../assetTrends";
import { greekBlockedNotice, greekHttpDisclosure, useDesktopText, type DesktopText } from "../desktopCopy";
import BalanceOverview from "../components/BalanceOverview";
import HacdDappConnect from "../components/HacdDappConnect";
import { formatInvokeError } from "../formatInvokeError";
import { useLocale } from "../locale";
import { maskHash } from "../privacy";
import { formatTxAmount } from "../husd";
import WalletConnection from "../components/WalletConnection";
import { formatCountdown, type Screen } from "./types";

type Props = {
  status: WalletStatus | null;
  portfolio?: import("../portfolio").PortfolioSeries;
  busy?: boolean;
  onAsset?: import("./types").OpenAsset;
  onToggleBalances?: () => void;
  assets: AssetSummary | null;
  assetTrends: AssetTrendHistory;
  history: TxRecord[];
  hideBalances: boolean;
  hideAddresses: boolean;
  fastPayReady: boolean;
  lastTx: string;
  privacy: PrivacySettings;
  onNavigate: (screen: Screen) => void;
  onOpenAgent: () => void;
  onNotify: (msg: string, kind: "error" | "info" | "success") => void;
  clearMessages: () => void;
};

export default function HomeScreen({
  status,
  busy,
  portfolio,
  onAsset,
  onToggleBalances,
  assets,
  assetTrends,
  history,
  hideBalances,
  hideAddresses,
  fastPayReady,
  lastTx,
  privacy,
  onNavigate,
  onOpenAgent,
  onNotify,
  clearMessages,
}: Props) {
  const { t } = useLocale();
  const tr = useDesktopText();
  const profile = status?.security_profile;
  const greekProfiles: Record<string, string> = {
    balanced: "Ισορροπημένο", strict: "Αυστηρό", standard: "Τυπικό", high: "Υψηλό",
  };
  /**
   * Said on the first screen, not discovered at the Send button.
   *
   * A person who installs this, creates a wallet and sees a balance has every
   * reason to believe the wallet works. Nothing on Home contradicted that, and
   * the contradiction arrived several screens later as a toast. This is the
   * same fact placed where it is still cheap to act on.
   */
  const sendBlocked = plainSendBlockedNotice(status?.node_url, status?.network_mode);
  /** The cost of the shipped default, said on the first screen rather than never. */
  const plaintextCost = officialNodePlaintextDisclosure(status?.node_url, status?.network_mode);

  return (
    <section className="dashboard-page">
      <HowItWorksPrompt
        copy={{
          title: t("docs.readPromptTitle"),
          body: t("docs.readPromptBody"),
          open: t("docs.howItWorks"),
          later: t("docs.readPromptLater"),
          never: t("docs.readPromptNever"),
        }}
        openExternal={open}
        onError={(error) => onNotify(formatInvokeError(error), "error")}
      />

      {sendBlocked ? (
        <div className="alert dashboard-send-blocked" role="note">
          <p>{tr(sendBlocked, greekBlockedNotice(status?.node_url))}</p>
          <button type="button" onClick={() => onNavigate("settings")}>
            {tr("Open Settings", "Άνοιγμα ρυθμίσεων")}
          </button>
        </div>
      ) : null}

      {plaintextCost ? (
        <div className="alert dashboard-send-blocked" role="note">
          <p>{tr(plaintextCost, greekHttpDisclosure)}</p>
          <button type="button" onClick={() => onNavigate("settings")}>
            {tr("Open Settings", "Άνοιγμα ρυθμίσεων")}
          </button>
        </div>
      ) : null}

      <div className="dashboard-grid">
        <article className="dashboard-card dashboard-portfolio-card">
          <BalanceOverview
            portfolioSeries={portfolio}
            busy={busy}
            onAsset={onAsset}
            onToggleBalances={onToggleBalances}
            canSend={!!status && !status.watch_only && status.hardware_signing_mode !== "airgap_only"}
            networkMode={status?.network_mode}
            shortcuts={
              <>
                <div className="portfolio-shortcuts">
                  {!status?.watch_only && <button className="primary" type="button" onClick={() => onNavigate("send")}>{tr("↑ Send", "↑ Αποστολή")}</button>}
                  <button type="button" onClick={() => onNavigate("receive")}>{tr("↓ Receive", "↓ Λήψη")}</button>
                </div>
                <WalletConnection status={status} onOpen={() => onNavigate("fullnode")} />
              </>
            }
            assets={assets}
            trends={assetTrends}
            hideBalances={hideBalances}
          />
          <div className="portfolio-meta">
            <span>{hideBalances ? tr("Balances hidden", "Κρυφά υπόλοιπα") : tr("Balances visible", "Ορατά υπόλοιπα")}</span>
            <span>{hideAddresses ? tr("Addresses hidden", "Κρυφές διευθύνσεις") : tr("Addresses visible", "Ορατές διευθύνσεις")}</span>
            {status?.seconds_until_lock != null ? (
              <span>{tr("Auto-lock", "Αυτόματο κλείδωμα")} {formatCountdown(status.seconds_until_lock)}</span>
            ) : null}
          </div>
        </article>

      </div>

      <div className="dashboard-panel-row">
        <section className="dashboard-card dashboard-activity-card">
          <DashboardHeading title={tr("Recent activity", "Πρόσφατη δραστηριότητα")} action={tr("View all", "Προβολή όλων")} onAction={() => onNavigate("history")} />
          {history.length === 0 ? (
            <div className="dashboard-empty">{tr("No wallet activity recorded on this device.", "Δεν υπάρχει καταγεγραμμένη δραστηριότητα στη συσκευή.")}</div>
          ) : (
            <div className="dashboard-activity-list">
              {history.slice(0, 5).map((row) => (
                <div className="dashboard-activity-row" key={`${row.tx_hash}-${row.timestamp}`}>
                  <span className={`activity-mark activity-${row.status ?? "pending"}`} aria-hidden>
                    {row.rail === "L2Fast" ? "FP" : "L1"}
                  </span>
                  <div>
                    <strong>{hideBalances || hideAddresses ? row.rail : row.summary || row.rail}</strong>
                    <small>{row.timestamp}</small>
                  </div>
                  <span className="activity-amount">{formatTxAmount(row, hideBalances, status?.network_mode)}</span>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="dashboard-card dashboard-status-card">
          <DashboardHeading title={tr("Fast Pay status", "Κατάσταση Fast Pay")} />
          <StatusLine label={tr("Status", "Κατάσταση")} value={fastPayReady ? tr("Ready", "Έτοιμο") : tr("Setup required", "Χρειάζεται ρύθμιση")} ready={fastPayReady} />
          <StatusLine label={tr("Channel", "Κανάλι")} value={status?.channel_id ? tr("Open", "Ανοιχτό") : tr("Not configured", "Χωρίς ρύθμιση")} ready={Boolean(status?.channel_id)} />
          <StatusLine label={tr("Route", "Διαδρομή")} value={status?.l2_enabled ? tr("L2 enabled", "Ενεργό L2") : tr("L1 only", "Μόνο L1")} ready={Boolean(status?.l2_enabled)} />
          {!status?.watch_only ? (
            <button type="button" className="dashboard-text-action" onClick={() => onNavigate("fastpay")}>{tr("Manage Fast Pay", "Διαχείριση Fast Pay")}</button>
          ) : null}
        </section>

        <section className="dashboard-card dashboard-status-card">
          <DashboardHeading title={tr("Security status", "Ασφάλεια")} />
          <StatusLine label={tr("Encrypted vault", "Κρυπτογραφημένη θυρίδα")} value={status?.locked ? tr("Locked", "Κλειδωμένη") : tr("Active", "Ενεργή")} ready={!status?.locked} />
          <StatusLine label={tr("Security profile", "Προφίλ ασφάλειας")} value={profile ? tr(profile, greekProfiles[profile] ?? profile) : tr("Unavailable", "Μη διαθέσιμο")} ready={Boolean(status?.security_profile)} />
          <StatusLine label={tr("Signing", "Υπογραφή")} value={signingLabel(status, tr)} ready={Boolean(status?.signing_available)} />
          <StatusLine label={tr("Screen protection", "Προστασία οθόνης")} value={privacy.screen_privacy ? tr("Protected", "Ενεργή") : tr("Standard", "Τυπική")} ready={privacy.screen_privacy} />
          <button type="button" className="dashboard-text-action" onClick={() => onNavigate("security")}>{tr("Review security", "Έλεγχος ασφάλειας")}</button>
        </section>

        <AgentWalletCard onOpenAgent={onOpenAgent} />
      </div>

      {lastTx ? (
        <div className="success-box dashboard-last-tx">
          {tr("Last transaction:", "Τελευταία συναλλαγή")} <code>{maskHash(lastTx, hideAddresses)}</code>
        </div>
      ) : null}

      <div className="dashboard-dapp-card">
        <HacdDappConnect
          watchOnly={status?.watch_only}
          pauseAutoLockDapp={privacy.pause_auto_lock_dapp ?? true}
          onNotify={(msg, kind) => {
            clearMessages();
            onNotify(msg, kind);
          }}
        />
      </div>
    </section>
  );
}

/**
 * The Agent Wallet, seen from My Wallet.
 *
 * This card cannot show an agent balance, a spend figure or a pending-approval
 * count, and does not pretend to. Reading any of that needs the Agent Wallet's
 * own key, and the two spaces never hold an unlock session at the same time.
 *
 * It also states the consequence of the button, which is the one thing someone
 * on this screen cannot guess: going there locks this wallet.
 */
function AgentWalletCard({ onOpenAgent }: { onOpenAgent: () => void }) {
  const tr = useDesktopText();
  return (
    <section className="dashboard-card dashboard-agent-card">
      <DashboardHeading title={tr("AI Agent Wallet", "Πορτοφόλι AI")} />
      <div className="dashboard-agent-body">
        <span className="dashboard-agent-mark" aria-hidden>
          <svg viewBox="0 0 24 24" role="presentation">
            <rect x="4" y="7" width="16" height="12" rx="3" />
            <circle cx="9.5" cy="13" r="1.4" />
            <circle cx="14.5" cy="13" r="1.4" />
            <path d="M12 7V4" />
            <circle cx="12" cy="3" r="1.1" />
          </svg>
        </span>
        <p className="dashboard-agent-copy">
          {tr("A separate wallet with its own key and its own spending limits, for payments an AI agent asks you to approve.", "Ξεχωριστό πορτοφόλι με δικό του κλειδί και όρια δαπανών για πληρωμές που ζητά να εγκρίνεις ένας βοηθός AI.")}
        </p>
      </div>
      <button type="button" className="dashboard-agent-open" onClick={onOpenAgent}>
        {tr("Open AI Agent Wallet", "Άνοιγμα πορτοφολιού AI")}
      </button>
      <p className="dashboard-agent-note">
        {tr("Opening it locks My Wallet. The two never share a key, a passphrase or an unlock session, so only one is open at a time.", "Το προσωπικό πορτοφόλι θα κλειδώσει. Τα δύο πορτοφόλια έχουν ανεξάρτητα κλειδιά, φράσεις πρόσβασης και συνεδρίες ξεκλειδώματος.")}
      </p>
    </section>
  );
}

function DashboardHeading({ title, action, onAction }: { title: string; action?: string; onAction?: () => void }) {
  return (
    <div className="dashboard-card-heading">
      <h2>{title}</h2>
      {action && onAction ? <button type="button" onClick={onAction}>{action}</button> : null}
    </div>
  );
}

function StatusLine({ label, value, ready }: { label: string; value: string; ready: boolean }) {
  return (
    <div className="dashboard-status-line">
      <span>{label}</span>
      <strong className={ready ? "ready" : "neutral"}>{value}</strong>
    </div>
  );
}

function signingLabel(status: WalletStatus | null, tr: DesktopText): string {
  if (!status) return tr("Unavailable", "Μη διαθέσιμο");
  if (status.hardware_signing_mode === "airgap_only") return tr("Cold Vault", "Εκτός σύνδεσης");
  if (status.hardware_signing_mode === "webauthn_gate") return tr("WebAuthn gated", "Έλεγχος WebAuthn");
  if (status.watch_only) return tr("Watch only", "Μόνο προβολή");
  return status.signing_available ? tr("Local signing", "Τοπική υπογραφή") : tr("Unavailable", "Μη διαθέσιμο");
}
