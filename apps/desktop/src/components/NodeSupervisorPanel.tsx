import { useDesktopText } from "../desktopCopy";
/**
 * THE NODE SCREEN.
 *
 * Nine states, and every one of them says what is true, what was checked and
 * what can be pressed. The hard part of this screen is the sync: it takes
 * minutes, and while it runs a real mainnet catch-up and a node that has
 * quietly started a private chain of its own look identical, because both show
 * a climbing height. So the chain being watched is named next to the height
 * whenever a height is shown, and it is named by the pinned block one hash
 * rather than by the node's own say-so.
 *
 * The selected endpoint is separate from the process being monitored.
 * Start and Stop must never switch a person's wallet to another URL.
 */
import {
  nodeSyncView,
  recordSyncSample,
  syncVerdictFromAnchor,
  type SyncSample,
} from "@hacash/wallet-ui";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { api, type NodeSupervisorReport } from "../api";
import { formatInvokeError } from "../formatInvokeError";
import {
  binaryProvenance, describeAge, formatStorage, nodeSupervisorView, peerCount, syncSampleOf,
} from "../nodeSupervisor";
import { greekAge, greekChain, greekNodeDetail, greekOffer, greekReach, greekSync, nodeHeadline } from "../nodeGreek";
import NodeSyncProgress from "./NodeSyncProgress";

type Props = {
  onInfo: (message: string) => void;
  onError: (message: string) => void;
  disabled?: boolean;
  children?: (report: NodeSupervisorReport | null, changing: boolean) => ReactNode;
};

/**
 * How often the screen asks.
 *
 * The interesting state lasts minutes, so this is polled rather than returned
 * once. The status command starts nothing and stops nothing, so asking often
 * costs a loopback request and nothing else.
 */
const POLL_MS = 3000;

export default function NodeSupervisorPanel({ onInfo, onError, disabled, children }: Props) {
  const tr = useDesktopText();
  const [report, setReport] = useState<NodeSupervisorReport | null>(null);
  const [changing, setChanging] = useState(false);
  const [readError, setReadError] = useState("");
  const [pickedPath, setPickedPath] = useState("");
  const [trusted, setTrusted] = useState(false);
  const busy = changing || disabled;
  /**
   * The readings a finishing time is measured over.
   *
   * Kept here rather than computed from one report because there is no honest
   * way to a percentage from a single reading: a height on its own has no
   * denominator, and inventing one out of an assumed block interval is exactly
   * the sort of number the owner would be right to distrust. Two readings of
   * the node's own tip timestamp give the real spacing of the blocks it just
   * took in, and that is what turns a tip age into blocks still to go.
   */
  const [samples, setSamples] = useState<SyncSample[]>([]);
  const alive = useRef(true);
  const generation = useRef(0);
  const changingNow = useRef(false);
  const polling = useRef(false);

  const refresh = useCallback(async () => {
    if (changingNow.current || polling.current) return;
    polling.current = true;
    const request = generation.current;
    try {
      const next = await api.nodeSupervisorStatus();
      if (!alive.current || generation.current !== request) return;
      setReadError("");
      setReport(next);
      const sample = syncSampleOf(next);
      // A report with no numbers in it clears the run rather than leaving a
      // stale one to be averaged against whatever comes back next.
      setSamples((history) => (sample ? recordSyncSample(history, sample) : []));
    } catch (error) {
      if (!alive.current || generation.current !== request) return;
      setReport(null);
      setSamples([]);
      setReadError(formatInvokeError(error));
    } finally {
      polling.current = false;
    }
  }, []);

  useEffect(() => {
    alive.current = true;
    void refresh();
    const timer = setInterval(() => void refresh(), POLL_MS);
    return () => {
      alive.current = false;
      clearInterval(timer);
    };
  }, [refresh]);

  if (!report) {
    return (
      <>
        {children?.(null, changing)}
        <div className="node-supervisor" data-testid="node-supervisor">
          <h3>{tr("Local node", "Τοπικός κόμβος")}</h3>
          {readError ? <p role="alert" className="node-warn">{tr("Status unavailable.", "Η κατάσταση δεν είναι διαθέσιμη.")} {readError}</p> :
            <p className="muted">{tr("Checking this computer for a node…", "Αναζήτηση κόμβου στον υπολογιστή…")}</p>}
        </div>
      </>
    );
  }

  const view = nodeSupervisorView(report);
  const greek = tr("en", "el") === "el";
  const provenance = binaryProvenance(report);

  /**
   * WHEN THE SYNC BLOCK TAKES OVER FROM THE TWO LOOSE PARAGRAPHS.
   *
   * While a sync is running, or while the chain is the wrong one, the height
   * and the chain answer stop being two separate footnotes and become one
   * ordered block with the chain answer first. Everywhere else the panel keeps
   * its existing lines: a node that is already up to date is not syncing, and
   * a percentage of a finished thing is noise.
   */
  const showsSync = report.state === "catching_up" || report.anchor === "wrong";
  const sync = showsSync
    ? nodeSyncView(
        {
          // The supervisor already compared the node's block one against the
          // hash this wallet pins. Its verdict is translated here rather than
          // taken again, so the screen cannot hold two opinions of the chain.
          verdict: syncVerdictFromAnchor(report.anchor),
          chainSentence: report.watching,
          height: report.height,
        },
        samples,
      )
    : null;

  /**
   * A TOAST THAT DESCRIBES WHAT HAPPENED, NOT WHAT WAS ASKED FOR.
   *
   * The Start button used to pop "The node was asked to start." on every press,
   * including presses where nothing was started at all: a refused start and a
   * frozen dead child both produced the same green sentence. The report that
   * comes back is the only thing that knows, so the caller reads it rather than
   * being told in advance.
   */
  const run = async (
    what: () => Promise<NodeSupervisorReport>,
    said: (next: NodeSupervisorReport) => string | null,
  ) => {
    if (changingNow.current || busy) return;
    changingNow.current = true;
    generation.current += 1;
    setChanging(true);
    try {
      const next = await what();
      if (!alive.current) return;
      setReport(next);
      setSamples([]);
      const message = said(next);
      if (message) onInfo(message);
    } catch (error) {
      if (alive.current) onError(formatInvokeError(error));
    } finally {
      changingNow.current = false;
      setChanging(false);
    }
  };

  const restart = async () => {
    const stopped = await api.nodeSupervisorStop();
    if (!alive.current || stopped.ours || stopped.state !== "stopped" || !stopped.can_start || stopped.stopped_hard ||
        stopped.binary.path !== report.binary.path) return stopped;
    return api.nodeSupervisorStart();
  };
  const peers = peerCount(report);
  const metrics = report.ours && (report.state === "ready" || report.state === "catching_up");
  return (
    <>
      {children?.(report, changing)}
      <div className="node-supervisor" data-testid="node-supervisor" data-state={view.state}>
        <div className="node-machine">
          <div>
            <span className="node-kicker">{tr("Local node", "Τοπικός κόμβος")}</span>
            <h3>{report.binary.version ?? tr("Hacash full node", "Πλήρης κόμβος Hacash")}</h3>
          </div>
          {report.binary.path && (
            <span className="node-source">
              {report.binary.source === "bundled" ? tr("Bundled", "Περιλαμβάνεται στο HPAY") : report.binary.source === "picked" ? tr("Selected file", "Επιλεγμένο αρχείο") : tr("Local file", "Τοπικό αρχείο")}
            </span>
          )}
        </div>
        <p data-testid="node-headline" className={`node-headline tone-${view.tone}`}>
          {tr(view.headline, nodeHeadline(report))}
        </p>
        {/*
          THE SYNC, WHEN THERE IS ONE. Chain answer first, then the distance,
          then the time, and no element that fills unless both heights are real.
        */}
        {sync ? <NodeSyncProgress view={greek ? greekSync(report, sync, samples) : sync} /> : null}
        {metrics && (
          <dl className="node-metrics">
            <div><dt>{tr("Block height", "Ύψος μπλοκ")}</dt><dd>{report.height?.toLocaleString() ?? "N/A"}</dd></div>
            <div><dt>{tr("Latest block age", "Ηλικία τελευταίου μπλοκ")}</dt><dd>{report.tip_age_seconds == null ? "N/A" : tr(describeAge(report.tip_age_seconds), greekAge(report.tip_age_seconds))}</dd></div>
            <div><dt>{tr("Peers", "Συνδέσεις")}</dt><dd>{peers ?? "N/A"}</dd></div>
            <div><dt>{tr("Chain storage", "Χώρος αλυσίδας")}</dt><dd>{formatStorage(report.storage_bytes)}</dd></div>
          </dl>
        )}
        {metrics && peers === 0 && <p className="node-warn">{tr("No connected peers. Transactions may not reach the network.", "Δεν υπάρχουν συνδέσεις με άλλους κόμβους. Οι συναλλαγές ενδέχεται να μη φτάσουν στο δίκτυο.")}</p>}

        <div className="node-actions">
          {view.canStart ? (
            <button
              type="button"
              className="primary"
              disabled={busy}
              onClick={() =>
                void run(api.nodeSupervisorStart, (next) =>
                  // Only the states where a child of ours is actually running now
                  // count as "started". Everything else already says why on the
                  // panel itself, in a sentence that stays put.
                  next.ours && next.state !== "failed" ? tr("Local node started.", "Ο τοπικός κόμβος ξεκίνησε.") : null,
                )
              }
            >
              {tr("Start my node", "Εκκίνηση κόμβου")}
            </button>
          ) : null}
          {/*
            Drawn only for a process this wallet is holding. A foreign node has no
            stop button because this wallet has no way to stop it and no right to
            pretend otherwise.
          */}
          {view.canStop && report.ours ? (
            <>
              <button
                type="button"
                disabled={busy}
                onClick={() =>
                  void run(api.nodeSupervisorStop, (next) =>
                    next.ours ? null : tr("The node this wallet started has been stopped.", "Ο κόμβος που εκκίνησε το πορτοφόλι σταμάτησε."),
                  )
                }
              >
                {tr("Stop my node", "Διακοπή κόμβου")}
              </button>
              <button type="button" disabled={busy} onClick={() =>
                void run(restart, (next) => {
                  if (!next.ours && next.state === "stopped") return tr("Node stopped. Check the report before starting it again.", "Ο κόμβος σταμάτησε. Έλεγξε την αναφορά πριν τον εκκινήσεις ξανά.");
                  return next.ours && next.state !== "failed" ? tr("Node restarted.", "Ο κόμβος επανεκκινήθηκε.") : null;
                })
              }>{tr("Restart", "Επανεκκίνηση")}</button>
            </>
          ) : null}
          {changing && <span role="status">{tr("Updating node…", "Αλλαγή κατάστασης κόμβου…")}</span>}
        </div>

        <p data-testid="node-detail" className="muted">
          {tr(view.detail, greekNodeDetail(report))}
        </p>
        {greek && (
          <details className="node-files" open={view.tone === "bad" || report.state === "blocked" || undefined}>
            <summary>Τεχνικές λεπτομέρειες κόμβου</summary>
            <p>{report.headline} · {report.detail}</p>
            <p>{report.watching}</p>
            {report.reach && <p>{report.reach}</p>}
            {report.offers?.map((offer) => <p key={offer}>{offer}</p>)}
          </details>
        )}

        {/*
          The loose height line, for the states the sync block does not cover.
          Suppressed while it does, so a person is never reading two different
          sentences about the same height.
        */}
        {!sync && view.progress ? (
          <p data-testid="node-progress" className="node-progress">
            {tr(view.progress, `Μπλοκ ${report.height?.toLocaleString("el") ?? "N/A"}`)}
          </p>
        ) : null}

        {/*
          THE ANCHOR. Never omitted while a height is on screen, because a height
          is exactly the thing that cannot be told apart from a private chain.
          The sync block carries it when one is running.
        */}
        {!sync && view.watching ? (
          <p data-testid="node-watching" className={`node-watching tone-${view.tone}`}>
            {tr(view.watching, greekChain(report))}
          </p>
        ) : null}

        {/*
          Reachability is a different question from being up to date, and it is
          shown even under a green header. A node the whole network can read is
          not the same as a node that can get your transaction to a miner.
        */}
        {view.reach ? (
          <p data-testid="node-reach" className="muted">
            {tr(view.reach, greekReach(report))}
          </p>
        ) : null}

        <p data-testid="node-ownership" className="muted">
          {tr(view.ownership, report.ours
            ? "Το HPAY εκκίνησε τον κόμβο και μπορεί να τον σταματήσει. Ο κόμβος σταματά όταν κλείνεις το HPAY."
            : report.state === "foreign" ? "Ο κόμβος ανήκει σε άλλη διεργασία. Το HPAY δεν μπορεί να τον σταματήσει."
            : "Το HPAY δεν εκτελεί κόμβο.")}
        </p>

        {/*
          THE SETTINGS THE NODE IS ACTUALLY BEING GIVEN.
          This is read off disk on every poll rather than remembered from a write,
          because the file can be edited between one start and the next, and the
          peer count in it is the difference between a transaction being mined in
          two minutes and sitting unmined for two days.
        */}
        {report.config && report.config.outcome === "left_alone" ? (
          <p data-testid="node-config-untouched" className="node-warn">
            {greek && "Το HPAY διατήρησε τις υπάρχουσες ρυθμίσεις. "}{report.config.reason}
          </p>
        ) : null}

        {report.last_error_lines.length > 0 ? (
          <pre data-testid="node-last-lines" className="node-log">
            {report.last_error_lines.join("\n")}
          </pre>
        ) : null}

        {view.offers.length > 0 ? (
          <ul data-testid="node-offers">
            {view.offers.map((offer) => (
              <li key={offer}>{tr(offer, greekOffer(offer))}</li>
            ))}
          </ul>
        ) : null}

        {view.searched.length > 0 && report.state === "not_present" ? (
          <details data-testid="node-searched">
            <summary>{tr("Where this wallet looked", "Θέσεις αναζήτησης κόμβου")}</summary>
            <ul>
              {view.searched.map((entry) => (
                <li key={entry.path}>
                  <code>{entry.path}</code>: {entry.verdict}
                </li>
              ))}
            </ul>
          </details>
        ) : null}

        {report.ours || provenance ? (
          <details className="node-files">
            <summary>{tr("Node files and ports", "Αρχεία και θύρες κόμβου")}</summary>
            {provenance && <p data-testid="node-provenance" className="muted">{tr(provenance, `${report.binary.version ?? "Hacash"} · ${report.binary.path}${
              ["found", "legacy"].includes(report.binary.source ?? "") ? " · Η προέλευση του αρχείου δεν έχει επαληθευτεί." : ""
            }`)}</p>}
            <dl data-testid="node-locations">
              <dt>{tr("Chain folder", "Φάκελος αλυσίδας")}</dt><dd><code>{report.data_dir}</code></dd>
              <dt>{tr("Configuration", "Ρυθμίσεις")}</dt><dd><code>{report.config_path}</code></dd>
              <dt>API</dt><dd><code>{report.api_url}</code></dd>
              <dt>{tr("Peer port", "Θύρα συνδέσεων")}</dt><dd><code>{report.p2p_port}</code></dd>
            </dl>
          </details>
        ) : null}

        {!report.ours && report.state !== "foreign" ? (
          <details className="node-files" open={report.state === "not_present" || undefined}>
            <summary>{tr("Choose a node executable", "Επιλογή εκτελέσιμου αρχείου")}</summary>
            <div className="node-pick">
              <label htmlFor="node-binary-path">
                {tr("Path to a Hacash fullnode you already have on this computer", "Διαδρομή εγκατεστημένου πλήρους κόμβου Hacash στον υπολογιστή")}
              </label>
              <input
                id="node-binary-path"
                type="text"
                value={pickedPath}
                placeholder={tr("Path to fullnode.exe", "Διαδρομή προς το fullnode.exe")}
                disabled={busy}
                onChange={(event) => { setPickedPath(event.target.value); setTrusted(false); }}
              />
              <p className="node-warn">{tr("HPAY runs the chosen file to read its version. Check the source and verify the file before proceeding.", "Το HPAY εκτελεί το αρχείο για να διαβάσει την έκδοσή του. Έλεγξε την πηγή και επαλήθευσε το αρχείο πριν συνεχίσεις.")}</p>
              <label className="check-row">
                <input type="checkbox" checked={trusted} disabled={busy || !pickedPath.trim()}
                  onChange={(event) => setTrusted(event.target.checked)} />
                {tr("I trust this executable.", "Εμπιστεύομαι το εκτελέσιμο αρχείο.")}
              </label>
              <button
                type="button"
                disabled={busy || !trusted || pickedPath.trim().length === 0}
                onClick={() =>
                  void run(
                    () => api.nodeSupervisorSetBinary(pickedPath.trim()),
                    (next) => {
                      setPickedPath("");
                      setTrusted(false);
                      return next.binary.source === "picked" && next.binary.path ? tr("Node executable selected.", "Επιλέχθηκε εκτελέσιμο αρχείο κόμβου.") : null;
                    },
                  )
                }
              >
                {tr("Check and use file", "Έλεγχος και χρήση αρχείου")}
              </button>
              {report.binary.picked_path && (
                <button type="button" disabled={busy} onClick={() => void run(
                  () => api.nodeSupervisorSetBinary(null), () => tr("Cleared the selected file. HPAY will search its default locations.", "Η επιλογή καταργήθηκε. Το HPAY θα αναζητήσει το αρχείο στις προεπιλεγμένες θέσεις."),
                )}>{tr("Use default locations", "Χρήση προεπιλεγμένων θέσεων")}</button>
              )}
            </div>
          </details>
        ) : null}
      </div>
    </>
  );
}
