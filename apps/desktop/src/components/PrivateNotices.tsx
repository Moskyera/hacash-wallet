import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { api, type AssetSummary, type WalletStatus } from "../api";
import { useDesktopText } from "../desktopCopy";
import { balanceObserver, sessionForNotices, syncObserver } from "../walletSignals";

// Only opt-ins are stored. No account IDs, readings, event times or alert history.
const KEY = "hpay.privateNotices.v1";
const EVENT = "hpay-private-notices";
type Topic = "payments" | "sync";
function preference() {
  try {
    const value = localStorage.getItem(KEY);
    return value === "payments" || value === "sync" || value === "both" ? value : "";
  } catch { return ""; }
}

function subscribe(update: () => void) {
  window.addEventListener("storage", update);
  window.addEventListener(EVENT, update);
  return () => {
    window.removeEventListener("storage", update);
    window.removeEventListener(EVENT, update);
  };
}

function useTopics() {
  const value = useSyncExternalStore(subscribe, preference, () => "");
  return { payments: value === "payments" || value === "both", sync: value === "sync" || value === "both" };
}

export function PrivateNoticeSettings() {
  const tr = useDesktopText();
  const topics = useTopics();
  const [failed, setFailed] = useState(false);
  function toggle(topic: Topic) {
    const next = { ...topics, [topic]: !topics[topic] };
    try {
      if (!next.payments && !next.sync) localStorage.removeItem(KEY);
      else localStorage.setItem(KEY, next.payments && next.sync ? "both" : next.payments ? "payments" : "sync");
      window.dispatchEvent(new Event(EVENT));
      setFailed(false);
    } catch { setFailed(true); }
  }
  return <section>
    <h3>{tr("Private in-app alerts", "Ιδιωτικές ειδοποιήσεις στο HPAY")}</h3>
    <p className="muted small">{tr(
      "Applies immediately on this device. Alerts appear only while HPAY is unlocked and in focus. No amounts, addresses or system notifications.",
      "Οι επιλογές ισχύουν αμέσως στη συσκευή. Οι ειδοποιήσεις εμφανίζονται μόνο στο ενεργό, ξεκλείδωτο HPAY, χωρίς ποσά, διευθύνσεις ή ειδοποιήσεις συστήματος.",
    )}</p>
    <label className="check-row">
      <input type="checkbox" checked={topics.payments} onChange={() => toggle("payments")} />
      {tr("Possible payment · balance increase", "Πιθανή πληρωμή · αύξηση υπολοίπου")}
    </label>
    <p className="muted small">{tr(
      "Refreshes balances via your selected node every 15 seconds across wallet screens. Alerts use two readings and pause when balances are hidden. Verify transfers in History.",
      "Ανανέωση υπολοίπων από τον επιλεγμένο κόμβο ανά 15 δευτερόλεπτα σε όλες τις οθόνες. Απαιτούνται δύο μετρήσεις. Η απόκρυψη υπολοίπων διακόπτει τις ειδοποιήσεις. Έλεγξε τις μεταφορές στο Ιστορικό.",
    )}</p>
    <label className="check-row">
      <input type="checkbox" checked={topics.sync} onChange={() => toggle("sync")} />
      {tr("Local full node finishes syncing on mainnet", "Ολοκλήρωση συγχρονισμού τοπικού πλήρους κόμβου στο κύριο δίκτυο")}
    </label>
    {failed && <p role="alert">{tr("Could not save your alert settings.", "Αποτυχία αποθήκευσης επιλογών ειδοποιήσεων.")}</p>}
  </section>;
}

type Props = {
  status: WalletStatus | null;
  assets: AssetSummary | null;
  home: boolean;
  refreshBalance: () => Promise<void>;
};

function subscribeFocus(update: () => void) {
  window.addEventListener("focus", update);
  window.addEventListener("blur", update);
  document.addEventListener("visibilitychange", update);
  return () => {
    window.removeEventListener("focus", update);
    window.removeEventListener("blur", update);
    document.removeEventListener("visibilitychange", update);
  };
}

const focused = () => !document.hidden && document.hasFocus();

export function PrivateNotices(props: Props) {
  const { status } = props;
  const topics = useTopics();
  const visible = useSyncExternalStore(subscribeFocus, focused, () => false);
  const scope = sessionForNotices(status);
  if (!visible || !scope || !status) return null;
  const payments = topics.payments && !status.privacy.hide_balances;
  const sync = topics.sync && status.network_mode === "mainnet";
  if (!payments && !sync) return null;
  // A new scope mounts new observers and cancels any in-flight async work.
  return <SessionNotices key={JSON.stringify([scope, payments, sync])}
    {...props} status={status} scope={scope} payments={payments} sync={sync} />;
}

function SessionNotices({ status, scope, assets, home, refreshBalance, payments, sync }: Props & {
  status: WalletStatus; scope: string; payments: boolean; sync: boolean;
}) {
  const tr = useDesktopText();
  const [messages, setMessages] = useState<Topic[]>([]);
  const [observe] = useState(() => balanceObserver(status.network_mode));
  // Ignore any prior cached reading on mount, including after unlocking or refocusing.
  const previous = useRef(assets);
  const active = useRef(true);
  useEffect(() => { active.current = true; return () => { active.current = false; }; }, []);

  const announce = useCallback(async (topic: Topic) => {
    // A balance query can fail over to another node. Re-read the active session
    // before showing anything, independently of the slower status poll.
    try {
      const current = await api.status();
      if (active.current && focused() && sessionForNotices(current) === scope) {
        setMessages((old) => old.includes(topic) ? old : [...old, topic]);
      }
    } catch { /* No session confirmation, no notice. */ }
  }, [scope]);

  useEffect(() => {
    if (!payments || previous.current === assets) return;
    previous.current = assets;
    if (observe(assets, Date.now())) void announce("payments");
  }, [payments, assets, observe, announce]);

  useEffect(() => {
    if (home || !payments) return; // The dashboard already refreshes at this interval.
    let pending = false;
    const timer = window.setInterval(async () => {
      if (!focused() || pending) return;
      pending = true;
      try { await refreshBalance(); } finally { pending = false; }
    }, 15_000);
    return () => window.clearInterval(timer);
  }, [home, payments, refreshBalance]);

  useEffect(() => {
    if (!sync) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    const check = syncObserver();
    const poll = async () => {
      try {
        const report = await api.nodeSupervisorStatus();
        if (!cancelled && check(report, Date.now())) void announce("sync");
      } catch { check(null, Date.now()); }
      if (!cancelled) timer = setTimeout(poll, 15_000);
    };
    void poll();
    return () => { cancelled = true; clearTimeout(timer); };
  }, [sync, announce]);

  useEffect(() => {
    if (!messages.length) return;
    const timer = window.setTimeout(() => setMessages([]), 7000);
    return () => window.clearTimeout(timer);
  }, [messages]);

  if (!messages.length) return null;
  return <div className="toast toast-info" role="status" style={{ top: "auto", bottom: 20 }}>
    {messages.includes("payments") && <div>{tr(
      "Two readings show a higher balance. Verify the payment in History before treating it as confirmed.",
      "Δύο μετρήσεις δείχνουν αύξηση υπολοίπου. Έλεγξε την πληρωμή στο Ιστορικό πριν τη θεωρήσεις επιβεβαιωμένη.",
    )}</div>}
    {messages.includes("sync") && <div>{tr(
      "Your local full node has caught up with Hacash mainnet.",
      "Ο τοπικός πλήρης κόμβος συγχρονίστηκε με το κύριο δίκτυο Hacash.",
    )}</div>}
  </div>;
}
