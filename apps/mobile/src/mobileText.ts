import { useLocale } from "./locale";
import type { TxStatus } from "./api";

// Keep shared navigation in the catalog. These mobile features use Greek or
// the app's English fallback until other languages are available.
export type MobileText = (en: string, el: string) => string;
export const english: MobileText = (en) => en;
const greek: MobileText = (_, el) => el;

export function useMobileText(): MobileText {
  return useLocale().locale === "el" ? greek : english;
}

export function txStatusLabel(status: TxStatus, tr: MobileText): string {
  if (status === "pending") return tr("pending", "σε αναμονή");
  if (status === "failed") return tr("failed", "αποτυχία");
  return tr("confirmed", "επιβεβαιωμένη");
}
