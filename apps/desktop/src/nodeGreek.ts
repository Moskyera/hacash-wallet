import { estimateSyncTarget, type NodeSyncView, type SyncSample } from "@hacash/wallet-ui";
import type { NodeSupervisorReport } from "./api";
import { peerCount } from "./nodeSupervisor";

export function greekAge(seconds: number) {
  if (seconds < 90) return `${Math.round(seconds)} δευτ.`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} λεπτά`;
  if (seconds < 172800) return `${Math.round(seconds / 3600)} ώρες`;
  return `${Math.round(seconds / 86400)} ημέρες`;
}

export function nodeHeadline(node: NodeSupervisorReport) {
  if (node.anchor === "wrong") return "Λάθος δίκτυο";
  if (node.headline === "Check your system clock") return "Έλεγξε την ώρα του υπολογιστή";
  if (node.headline === "Could not verify the full node") return "Αποτυχία επαλήθευσης του κόμβου";
  if (node.headline === "Your node opened a different folder") return "Ο κόμβος άνοιξε διαφορετικό φάκελο";
  if (node.headline === "Your node stopped answering") return "Ο κόμβος δεν αποκρίνεται";
  return {
    not_present: "Δεν βρέθηκε εκτελέσιμο αρχείο κόμβου",
    blocked: "Η εκκίνηση εμποδίστηκε",
    starting: "Εκκίνηση κόμβου…",
    catching_up: peerCount(node) === 0 ? "Αναμονή συνδέσεων" : "Συγχρονισμός κόμβου",
    ready: "Ο κόμβος είναι ενημερωμένος",
    foreign: "Ένας άλλος κόμβος εκτελείται στον υπολογιστή",
    failed: "Σφάλμα τοπικού κόμβου",
    stopping: "Διακοπή λειτουργίας κόμβου…",
    stopped: "Ο κόμβος δεν εκτελείται",
  }[node.state];
}

export function greekChain(node: NodeSupervisorReport) {
  if (node.anchor === "wrong") return "Η αλυσίδα διαφέρει από το κύριο δίκτυο Hacash. Το HPAY απορρίπτει τη σύνδεση.";
  return node.anchor === "confirmed"
    ? "Επαληθεύτηκε το πρώτο μπλοκ του κύριου δικτύου Hacash."
    : "Δεν έχει επαληθευτεί ακόμη το πρώτο μπλοκ του κύριου δικτύου Hacash.";
}

export function greekNodeDetail(node: NodeSupervisorReport) {
  const age = node.tip_age_seconds;
  const limit = node.max_tip_age_seconds;
  if (node.anchor === "wrong") return "Διέκοψε τη λειτουργία του κόμβου και έλεγξε τις ρυθμίσεις δικτύου.";
  if (node.headline === "Check your system clock") return "Η ώρα του τελευταίου μπλοκ είναι πάνω από πέντε λεπτά μπροστά από το ρολόι του υπολογιστή.";
  if (node.state === "ready" || node.state === "catching_up") {
    const minimum = node.detail.match(/^HPAY requires at least mainnet block (\d+)/);
    if (minimum) return `Απαιτείται τουλάχιστον το μπλοκ ${minimum[1]} του κύριου δικτύου.`;
    if (age == null) return "Αναμονή χρονικής σήμανσης του τελευταίου μπλοκ.";
    const threshold = limit == null ? "" : ` Το όριο είναι ${greekAge(limit)}.`;
    return `Ηλικία τελευταίου μπλοκ ${greekAge(age)}.${threshold}`;
  }
  if (node.stopped_hard) return "Ο κόμβος τερματίστηκε αναγκαστικά. Κατά την επανεκκίνηση ενδέχεται να ελέγξει τα τελευταία μπλοκ.";
  return {
    starting: "Αναμονή απόκρισης του τοπικού API.",
    stopping: "Περίμενε να ολοκληρωθεί ο τερματισμός.",
    stopped: "Η εκκίνηση δεν αλλάζει τη σύνδεση του πορτοφολιού. Μπορείς να επιλέξεις τον κόμβο μετά τον συγχρονισμό.",
    not_present: node.binary.picked_path
      ? "Έλεγξε τη διαδρομή που επέλεξες. Το HPAY δεν θα ξεκινήσει διαφορετικό αρχείο αυτόματα."
      : "Χρησιμοποίησε το πλήρες πακέτο HPAY ή επίλεξε ένα αξιόπιστο εκτελέσιμο αρχείο.",
    foreign: "Έλεγξε τη διεύθυνση και τον διαχειριστή του κόμβου πριν τον επιλέξεις από τις Ρυθμίσεις.",
    blocked: "Έλεγξε τα στοιχεία του αρχείου και τις θύρες στις τεχνικές λεπτομέρειες πριν συνεχίσεις.",
    failed: "Δες την αναφορά σφάλματος στις τεχνικές λεπτομέρειες πριν συνεχίσεις.",
  }[node.state];
}

export function greekReach(node: NodeSupervisorReport) {
  if (node.peers_total != null) return "Ο κόμβος αναφέρει μόνο το πλήθος συνδέσεων. Η κατεύθυνσή τους είναι άγνωστη.";
  if (node.peers_inbound != null && node.peers_outbound != null) {
    return `Εισερχόμενες συνδέσεις ${node.peers_inbound} · Εξερχόμενες ${node.peers_outbound}`;
  }
  return "Η δυνατότητα προώθησης συναλλαγών δεν έχει επιβεβαιωθεί.";
}

export function greekOffer(offer: string) {
  if (offer.startsWith("Keep using")) return "Μπορείς να συνεχίσεις να χρησιμοποιείς τον ήδη επιλεγμένο κόμβο.";
  if (offer.startsWith("Point the wallet")) return "Δώσε τη διαδρομή ενός ήδη εγκατεστημένου κόμβου Hacash.";
  if (offer.startsWith("Put the file back")) return "Επανάφερε το αρχείο ή ενημέρωσε τη διαδρομή του.";
  if (offer.startsWith("Build one yourself")) return "Μπορείς να μεταγλωττίσεις τον κόμβο ακολουθώντας τα βήματα 1 και 2 στο docs/l2/YOUR-FIRST-MAINNET-CHANNEL.md.";
  return "Χρησιμοποίησε μόνο επαληθευμένο αρχείο. Ένας κακόβουλος κόμβος μπορεί να εμφανίσει ψευδή στοιχεία συναλλαγών και υπολοίπων.";
}

// Translate the measured result without overriding the shared safety gates.
export function greekSync(node: NodeSupervisorReport, view: NodeSyncView, samples: SyncSample[]): NodeSyncView {
  const { atHeight, targetHeight, percent } = view.distance;
  const wrong = view.chain.verdict === "mismatched";
  const height = atHeight?.toLocaleString("el");
  const distance = atHeight == null ? "Άγνωστο ύψος αλυσίδας."
    : wrong ? `Το μπλοκ ${height} ανήκει σε άλλη αλυσίδα. Δεν εμφανίζεται πρόοδος.`
    : view.showsBar && targetHeight != null && percent != null
      ? `Μπλοκ ${height} από περίπου ${targetHeight.toLocaleString("el")} · ${percent}% · απομένουν περίπου ${(targetHeight - atHeight).toLocaleString("el")} μπλοκ.`
      : `Μπλοκ ${height}. Δεν υπάρχει ακόμη εκτίμηση προόδου.`;
  const seconds = view.remaining.known ? estimateSyncTarget(samples)?.secondsLeft : null;
  const remaining = wrong ? "Ο συγχρονισμός με αυτή την αλυσίδα δεν οδηγεί στο κύριο δίκτυο."
    : view.chain.verdict !== "matched" ? "Ο χρόνος θα υπολογιστεί μετά την επαλήθευση της αλυσίδας."
    : seconds == null ? "Χρειάζονται περισσότερες μετρήσεις προόδου για εκτίμηση χρόνου."
    : `Εκτιμώμενος χρόνος που απομένει περίπου ${greekAge(seconds)}.`;
  return {
    ...view,
    chain: { ...view.chain, text: greekChain(node) },
    distance: { ...view.distance, text: distance },
    remaining: { ...view.remaining, text: remaining },
  };
}
