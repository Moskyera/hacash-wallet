import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useLocale } from "../locale";

type Action = "save" | "verify" | "disable" | "status";

export default function RecoveryCopy({ busy }: { busy: boolean }) {
  const { locale } = useLocale();
  const el = locale === "el";
  const [stamp, setStamp] = useState<number | null | undefined>();
  const [pass, setPass] = useState("");
  const [working, setWorking] = useState(false);
  const [note, setNote] = useState("");
  const [confirm, setConfirm] = useState(false);
  useEffect(() => {
    let current = true;
    invoke<number | null>("wallet_recovery_copy", { action: "status", passphrase: "" })
      .then(t => { if (current) setStamp(t); })
      .catch(() => { if (current) setNote(el ? "Μη διαθέσιμο για αυτό το πορτοφόλι." : "Unavailable for this wallet."); });
    return () => { current = false; };
  }, [el]);
  async function run(action: Action) {
    if (busy || working || !pass) return;
    setWorking(true);
    setNote("");
    setConfirm(false);
    const task = invoke<number | null>("wallet_recovery_copy", { action, passphrase: pass });
    setPass("");
    try {
      setStamp(await task);
      setNote(action === "disable" ? (el ? "Το τοπικό αντίγραφο διαγράφηκε." : "Local copy removed.")
        : action === "verify" ? (el ? "Η αποκρυπτογράφηση, η διεύθυνση και τα αρχεία επαληθεύτηκαν." : "Decryption, address and files verified.")
        : (el ? "Το αντίγραφο επαληθεύτηκε και αποθηκεύτηκε." : "Copy verified and saved."));
    } catch {
      setNote(el ? "Αποτυχία ελέγχου. Έλεγξε τον κωδικό και το αρχείο πριν βασιστείς σε αυτό." : "Check failed. Verify the password and file before relying on this copy.");
    } finally { setWorking(false); }
  }
  const disabled = !pass || working || busy;
  return <section className="recovery-copy">
    <h3>{el ? "Αυτόματο κρυπτογραφημένο αντίγραφο" : "Automatic encrypted backup"}</h3>
    <p>{el ? "Ένα τοπικό αντίγραφο ανανεώνεται στο πρώτο ξεκλείδωμα με κωδικό μετά από 24 ώρες. Η επαλήθευση δεν αλλάζει το πορτοφόλι." : "One local copy refreshes on the first password unlock after 24 hours. Verification leaves the live wallet unchanged."}</p>
    <p className="muted">{el ? "Αρχείο HPAY-recovery.json στον φάκελο HacashWallet. Με αλλαγή κωδικού ή πολιτικής ασφαλείας χρειάζεται νέα ενεργοποίηση. Με την επαναφορά της εφαρμογής το αρχείο διαγράφεται. Φύλαξε και ξεχωριστό αντίγραφο εκτός συσκευής." : "HPAY-recovery.json lives in the HacashWallet folder. Re-enable after changing your password or vault policy. Reset removes this file. Keep a separate offline backup."}</p>
    {stamp !== undefined && <>
      <p>{stamp ? (el ? "Τελευταία αποθήκευση " : "Last saved ") + new Date(stamp * 1000).toLocaleString(locale) : (el ? "Ανενεργό" : "Off")}</p>
      <label htmlFor="copy-pass">{el ? "Κωδικός πορτοφολιού" : "Wallet password"}</label>
      <input id="copy-pass" type="password" autoComplete="off" disabled={busy || working} value={pass} onChange={e => setPass(e.target.value)} />
      <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 10 }}>
        <button type="button" disabled={disabled} onClick={() => void run("save")}>
          {stamp ? (el ? "Ανανέωση τώρα" : "Refresh now") : (el ? "Ενεργοποίηση και αποθήκευση" : "Enable and save")}
        </button>
        {stamp != null && <>
          <button type="button" disabled={disabled} onClick={() => void run("verify")}>{el ? "Έλεγχος ανάκτησης" : "Check recovery"}</button>
          <button type="button" disabled={disabled} onClick={() => confirm ? void run("disable") : setConfirm(true)}>
            {confirm ? (el ? "Επιβεβαίωση διαγραφής" : "Confirm removal") : (el ? "Απενεργοποίηση και διαγραφή" : "Disable and remove")}
          </button>
          {confirm && <button type="button" onClick={() => setConfirm(false)}>{el ? "Άκυρο" : "Cancel"}</button>}
        </>}
      </div>
    </>}
    <p role="status">{working ? (el ? "Έλεγχος…" : "Checking…") : note}</p>
  </section>;
}
