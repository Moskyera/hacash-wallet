import { english, type MobileText } from "./mobileText";
import { isCanonicalNativeAssetList, plainSendBlockedNotice, type NativeAssetBalance } from "@hacash/wallet-ui";
import type { PlatformSecurityStatus, WalletSettings } from "./api";
import { api, type NativeAssetSendPreview, type PreparedOperationView, type TxRecord, type WalletStatus } from "./api";
import { formatHacMei } from "./privacy";

// https://explorer.hacash.org/asset/1027
// Only this serial on Hacash mainnet is HUSD. Never infer identity from a ticker.
export const HUSD_SERIAL = "1027";
export const HUSD_NAME = "HACD Labs Bridged USD";
const DECIMALS = 6;
const MAX_UNITS = "18446744073709551615";
// AssetAmt.amount is a Fold64 on the wire, with 3 bits reserved for length.
const MAX_TRANSFER_UNITS = (1n << 61n) - 1n;
type Network = WalletStatus["network_mode"];

function isUnits(raw: string): boolean {
  return typeof raw === "string" && /^(0|[1-9][0-9]{0,19})$/.test(raw)
    && (raw.length < MAX_UNITS.length || raw <= MAX_UNITS);
}

/** One decimal separator, no thousands groups, exponents, signs or rounding. */
export function parseHusdAmount(input: string): string | null {
  const match = /^(0|[1-9][0-9]{0,13})(?:[.,]([0-9]{1,6}))?$/.exec(input);
  if (!match) return null;
  const units = (match[1] + (match[2] ?? "").padEnd(DECIMALS, "0")).replace(/^0+/, "");
  return isUnits(units) && BigInt(units) <= MAX_TRANSFER_UNITS ? units : null;
}

export function formatHusdAmount(units: string): string {
  if (!isUnits(units)) return "N/A";
  const digits = units.padStart(DECIMALS + 1, "0");
  const fraction = digits.slice(-DECIMALS).replace(/0+$/, "");
  return digits.slice(0, -DECIMALS) + (fraction ? "." + fraction : "");
}

/** Unknown or invalid balance data must not be presented as a zero balance. */
export function splitNativeAssets(assets: readonly NativeAssetBalance[] | undefined, network?: Network) {
  if (network !== "mainnet") return { husd: null, others: assets ?? [] };
  const valid = assets && isCanonicalNativeAssetList(assets)
    && assets.every((item) => typeof item.serial === "string" && typeof item.amount === "string");
  return {
    husd: valid ? assets.find((item) => item.serial === HUSD_SERIAL)?.amount ?? "0" : null,
    others: assets?.filter((item) => item.serial !== HUSD_SERIAL) ?? [],
  };
}

// Generic HIP-20 views already fall back to the serial when metadata is unavailable.
// Use the same fallback for a conflicting ticker from the optional indexer.
export async function loadOtherAssetMetadata(serial: string) {
  const item = await api.queryNativeAssetMetadata(serial);
  if (item.serial !== serial || item.ticket.toUpperCase() === "HUSD" || item.name.trim() === HUSD_NAME) {
    throw new Error("Unverified HIP-20 metadata");
  }
  return item;
}

export function formatTxAmount(tx: TxRecord, hidden: boolean, networkMode?: Network): string {
  if (tx.asset_serial == null) {
    return hidden ? "•••• HAC" : `${formatHacMei(tx.amount_mei)} HAC`;
  }
  if (hidden) return "••••";
  const units = tx.asset_amount ?? "";
  if (tx.network_mode === "mainnet" && networkMode === "mainnet" && tx.asset_serial === HUSD_SERIAL) {
    return `${formatHusdAmount(units)} HUSD`;
  }
  return `${isUnits(units) ? units : "N/A"} units · #${tx.asset_serial}`;
}

// Preparation obtains a fresh fee quote. Never authorize a different payment
// or a higher (or lower) fee without showing the user another preview.
export function matchesHusdPreview(prepared: PreparedOperationView, preview: NativeAssetSendPreview): boolean {
  const matches = (label: string, value: string) => {
    const fields = prepared.display.fields.filter((field) => field.label === label);
    return fields.length === 1 && fields[0].value === value;
  };
  return prepared.kind === "native_asset" && prepared.network_mode === "mainnet" && prepared.chain_id === 0
    && prepared.wallet_address === preview.from && preview.serial === HUSD_SERIAL
    && matches("Asset serial", HUSD_SERIAL) && matches("Recipient", preview.to)
    && matches("Amount", preview.amount) && matches("HUSD amount", formatHusdAmount(preview.amount))
    && matches("Network fee", preview.fee_wire);
}

/** Reflect the existing native asset signing policy before collecting payment details. */
export function husdSendNotice(
  status: WalletStatus | null,
  settings: WalletSettings | null,
  security: PlatformSecurityStatus | null,
  tr: MobileText = english,
): string | null {
  if (!status || status.locked || !status.address) return tr("Unlock this wallet to send HUSD.", "Ξεκλείδωσε το πορτοφόλι για να στείλεις HUSD.");
  if (status.network_mode !== "mainnet") return tr("HUSD is available on Hacash mainnet.", "Το HUSD διατίθεται στο κύριο δίκτυο Hacash.");
  if (status.watch_only || status.hardware_signing_mode === "watch_only") return tr("Watch-only wallets can receive HUSD. Use the signing wallet to send.", "Μπορείς μόνο να λαμβάνεις HUSD εδώ. Χρησιμοποίησε το πορτοφόλι υπογραφής για αποστολή.");
  if (status.hardware_signing_mode === "airgap_only") return tr("Cold Vault wallets cannot send HUSD online.", "Το Cold Vault δεν υποστηρίζει ηλεκτρονική αποστολή HUSD.");
  if (status.hardware_signing_mode === "webauthn_gate" || status.security_profile === "paranoid") {
    return tr("This signing policy requires WebAuthn. Use the desktop wallet with your registered security key.", "Η πολιτική υπογραφής απαιτεί WebAuthn. Χρησιμοποίησε την εφαρμογή υπολογιστή με το καταχωρισμένο κλειδί ασφαλείας.");
  }
  if (!status.signing_available) return tr("Signing is unavailable for this wallet.", "Η υπογραφή δεν είναι διαθέσιμη για αυτό το πορτοφόλι.");
  if (!settings || !security) return tr("Wallet security status unavailable. Refresh Home before sending.", "Η κατάσταση ασφαλείας δεν είναι διαθέσιμη. Ανανέωσε την αρχική οθόνη πριν στείλεις.");
  if (settings.biometric_send_enabled === false) return tr("This wallet requires biometric confirmation for HUSD. Refresh the wallet security settings.", "Απαιτείται βιομετρική επιβεβαίωση για HUSD. Ανανέωσε τις ρυθμίσεις ασφαλείας.");
  if (!security.native_biometric_available) return tr("HUSD transfers require a supported biometric enrolled on this device.", "Για αποστολή HUSD χρειάζεσαι βιομετρικό έλεγχο ρυθμισμένο στη συσκευή.");
  const blocked = plainSendBlockedNotice(status.node_url, status.network_mode);
  return blocked ? tr(blocked, "Η αποστολή μέσω μη κρυπτογραφημένου απομακρυσμένου κόμβου αποκλείστηκε. Επίλεξε κόμβο HTTPS ή τοπικό κόμβο στις Ρυθμίσεις.") : null;
}
