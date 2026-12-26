import type { TxRecord, WalletStatus } from "../api";
import TxStatusMark from "../components/TxStatusMark";
import { canOpenTxInExplorer } from "../explorer";
import { maskAddress, maskHash } from "../privacy";
import { formatTxAmount } from "../husd";
import { openTxInExplorer } from "../txHistory";
import ChainHistory from "../components/ChainHistory";
import { useLocale } from "../locale";

type Props = {
  txHistory: TxRecord[];
  networkMode?: WalletStatus["network_mode"];
  hideAddresses: boolean;
  hideBalances: boolean;
  onNotify: (msg: string, kind: "error" | "info" | "success") => void;
};

function railLabel(rail: string): string {
  if (rail === "L2Fast") return "Fast Pay";
  if (rail === "L1OnChain") return "On-chain";
  return rail;
}

export default function HistoryScreen({ txHistory, networkMode, hideAddresses, hideBalances, onNotify }: Props) {
  const el=useLocale().locale==="el";
  return (
    <section className="panel panel-wide">
      <h2>{el?"Ιστορικό συναλλαγών":"Transaction history"}</h2>
      <ChainHistory key={String(networkMode)+hideBalances+hideAddresses} hidden={hideBalances} privateAddress={hideAddresses} />
      <h3>{el?"Τοπικό ιστορικό πορτοφολιού":"Local wallet activity"}</h3>
      {txHistory.length === 0 ? (
        <p className="muted">No transactions recorded yet.</p>
      ) : (
        <div className="table-wrap">
          <table className="data-table history-table">
            <thead>
              <tr>
                <th aria-label="Status" />
                <th>Time</th>
                <th>Rail</th>
                <th>From</th>
                <th>To</th>
                <th>Amount</th>
                <th>Tx hash</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {txHistory.map((tx) => {
                const showExplorer = canOpenTxInExplorer(tx.rail, tx.tx_hash);
                return (
                  <tr
                    key={`${tx.tx_hash}-${tx.timestamp}`}
                    className="history-row-clickable"
                    onClick={() => void openTxInExplorer(tx, onNotify)}
                    title={showExplorer ? "Open in block explorer" : "View transaction details"}
                  >
                    <td>
                      <TxStatusMark status={tx.status} />
                    </td>
                    <td className="history-time">{tx.timestamp}</td>
                    <td>{railLabel(tx.rail)}</td>
                    <td>
                      <code>{maskAddress(tx.from, hideAddresses)}</code>
                    </td>
                    <td>
                      <code>{maskAddress(tx.to, hideAddresses)}</code>
                    </td>
                    <td>{formatTxAmount(tx, hideBalances, networkMode)}</td>
                    <td>
                      <code>{maskHash(tx.tx_hash, hideAddresses)}</code>
                    </td>
                    <td>
                      {showExplorer ? (
                        <button
                          type="button"
                          className="ghost small"
                          onClick={(e) => {
                            e.stopPropagation();
                            void openTxInExplorer(tx, onNotify);
                          }}
                        >
                          Explorer
                        </button>
                      ) : (
                        <span className="muted">N/A</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <p className="muted small-note" style={{ marginTop: 12 }}>
        <span className="tx-status tx-status-confirmed">✓</span> completed &nbsp;
        <span className="tx-status tx-status-pending">●</span> processing &nbsp;
        <span className="tx-status tx-status-failed">✕</span> failed
      </p>
    </section>
  );
}
