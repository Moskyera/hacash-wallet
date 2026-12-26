import { HUSD_NAME, HUSD_SERIAL } from "../husd";

export default function HusdIdentity({ compact = false }: { compact?: boolean }) {
  return (
    <div className="mobile-husd-identity">
      <span className="mobile-husd-mark" aria-hidden="true">H$</span>
      <span>
        <strong>HUSD</strong>
        <small>{compact ? `#${HUSD_SERIAL}` : `${HUSD_NAME} · #${HUSD_SERIAL}`}</small>
      </span>
    </div>
  );
}
