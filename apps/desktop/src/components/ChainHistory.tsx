import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useLocale } from "../locale";

type Cursor = { height: number; position: number; anchor: string | null };
type Transfer = { height: number; time: number; tx: string; peer: string;
  flow: "sent" | "received" | "self"; quantity: string; asset: string };
type Page = { upper: number; lower: number; next: Cursor | null; transfers: Transfer[] };

export default function ChainHistory({ hidden, privateAddress }: {hidden: boolean; privateAddress: boolean}) {
  const { locale } = useLocale();
  const el = locale === "el";
  const [page, setPage] = useState<Page>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  const [height, setHeight] = useState("");
  const [filter, setFilter] = useState("all");
  const valid = !height || (/^[1-9]\d{0,9}$/.test(height) && Number(height) <= 4294967295);
  async function load(cursor: Cursor | null, append: boolean) {
    if (busy) return;
    setBusy(true);
    setError(false);
    try {
      const result = await invoke<Page>("wallet_chain_history", {cursor});
      if (!Array.isArray(result?.transfers)) throw Error();
      setPage(old => old && append ? {
        ...result, upper: old.upper, transfers: [...old.transfers, ...result.transfers]
      } : result);
    } catch { setError(true); }
    finally { setBusy(false); }
  }
  const names = el ? {received:"Λήψη",sent:"Αποστολή",self:"Σε εμένα"} :
    {received:"Received",sent:"Sent",self:"Self"};
  const visible = page?.transfers.filter(row => filter === "all" || row.flow === filter);
  return <section style={{border:"1px solid var(--border)",borderRadius:12,padding:16,marginBottom:16}}>
    <h3>{el ? "Μεταφορές στο blockchain" : "On-chain transfers"}</h3>
    <p className="muted">{el
      ? "Έλεγχος εισερχόμενων και εξερχόμενων μεταφορών στον επιλεγμένο κόμβο. Ξεκίνησε από το πιο πρόσφατο block ή επίλεξε ύψος. Έως 20 blocks και 48 συναλλαγές ανά αναζήτηση. Τα αποτελέσματα μένουν μόνο στην οθόνη."
      : "Read incoming and outgoing transfers from your selected node. Start at the latest block or choose a height. Each scan covers up to 20 blocks or 48 transactions. Results stay in this view only."}</p>
    <div style={{display:"flex",gap:8,flexWrap:"wrap",alignItems:"center"}}>
      <input style={{width:155}} aria-label={el ? "Ύψος block" : "Block height"} inputMode="numeric"
        placeholder={el ? "Τελευταίο block" : "Latest block"} value={height} disabled={busy}
        onChange={e => setHeight(e.target.value.trim())} />
      <button type="button" className="primary" disabled={busy || !valid}
        onClick={() => void load(height ? {height:Number(height),position:0,anchor:null} : null,false)}>
        {busy ? (el ? "Αναζήτηση…" : "Scanning…") : (el ? "Αναζήτηση" : "Scan blocks")}
      </button>
      {page?.next && <button type="button" disabled={busy} onClick={() => void load(page.next,true)}>
        {el ? "Παλαιότερες μεταφορές" : "Load older"}
      </button>}
      {page && <select style={{width:"auto"}} aria-label={el ? "Κατεύθυνση" : "Direction"} value={filter} onChange={e=>setFilter(e.target.value)}>
        <option value="all">{el?"Όλες":"All"}</option>
        {Object.entries(names).map(([v,k])=><option key={v} value={v}>{k}</option>)}
      </select>}
    </div>
    {error && <p role="alert">{el
      ? "Η σάρωση δεν ολοκληρώθηκε. Έλεγξε τον κόμβο, το ύψος και τη σύνδεση και ξεκίνησε νέα αναζήτηση."
      : "Scan incomplete. Check your node, height and connection, then start a new scan."}</p>}
    {page && <p role="status">Blocks {page.lower.toLocaleString(locale)} – {page.upper.toLocaleString(locale)} · {visible?.length} {el ? "μεταφορές" : "transfers"}
      {page.next?.position ? (el ? " · απομένουν συναλλαγές στο παλαιότερο block" : " · oldest block partially scanned") : ""}</p>}
    {visible && visible.length > 0 && <div className="table-wrap">
      <table className="data-table"><thead><tr>
        <th>Block</th><th>{el?"Ώρα":"Time"}</th><th>{el?"Κίνηση":"Flow"}</th>
        <th>{el?"Ποσό":"Amount"}</th><th>{el?"Διεύθυνση":"Peer"}</th><th>Tx</th>
      </tr></thead><tbody>
      {visible.map((row,i)=><tr key={i}>
        <td>{row.height}</td><td>{new Date(row.time*1000).toLocaleString(locale)}</td><td>{names[row.flow]}</td>
        <td>{hidden?"••••":row.quantity} {row.asset}</td>
        <td><code>{privateAddress?"••••":row.peer}</code></td>
        <td><code title={privateAddress ? undefined : row.tx}>{privateAddress?"••••":row.tx.slice(0,12)+"…"}</code></td>
      </tr>)}
      </tbody></table>
    </div>}
  </section>;
}
