import { createContext, useContext, type ReactNode } from "react";
import { useLocale } from "./locale";

// The shared catalog owns cross-platform labels. New desktop-only surfaces
// expose Greek and the same English fallback as the rest of the application.
export type DesktopText = (en: string, el: string) => string;
const english: DesktopText = (en) => en;
const greek: DesktopText = (_, el) => el;
const DesktopTextContext = createContext<DesktopText>(english);

export function DesktopCopyProvider({ children }: { children: ReactNode }) {
  const { locale } = useLocale();
  return <DesktopTextContext.Provider value={locale === "el" ? greek : english}>{children}</DesktopTextContext.Provider>;
}

export function useDesktopText() {
  return useContext(DesktopTextContext);
}

// Keep these in sync with the shared transport policy. The policy determines
// when to show each warning. This module only translates its presentation.
export const greekHttpDisclosure =
  "Η σύνδεση με τον επίσημο κόμβο Hacash γίνεται μόνο μέσω μη κρυπτογραφημένου HTTP. " +
  "Όποιος μεταφέρει την κίνησή σου (Wi-Fi, πάροχος ή VPN) μπορεί να συσχετίσει τη διεύθυνσή σου με τη σύνδεσή σου, " +
  "να δει την εξερχόμενη πληρωμή ή να προτείνει εσφαλμένο τέλος δικτύου. Έλεγξε το τέλος πριν υπογράψεις. " +
  "Δεν μπορεί να αλλάξει τον παραλήπτη, το ποσό ή την αλυσίδα ούτε να υπογράψει για εσένα. " +
  "Μπορείς να αποφύγεις αυτή την έκθεση με δικό σου τοπικό κόμβο στο http://127.0.0.1:8080.";

export function greekBlockedNotice(node?: string | null) {
  return `Μπορείς να δεις το υπόλοιπό σου. Η αποστολή έχει αποκλειστεί επειδή η σύνδεση με τον απομακρυσμένο κόμβο ${node ?? ""} ` +
    "χρησιμοποιεί μη κρυπτογραφημένο HTTP και κάποιος θα μπορούσε να αλλοιώσει τα στοιχεία προς υπογραφή. " +
    "Επίλεξε κόμβο μέσω HTTPS ή εκκίνησε έναν τοπικό κόμβο στο http://127.0.0.1:8080 και αναζήτησέ τον στις Ρυθμίσεις. " +
    "Αν χρησιμοποιεί άλλη θύρα, συμπλήρωσε τη διεύθυνσή του στις Ρυθμίσεις.";
}
