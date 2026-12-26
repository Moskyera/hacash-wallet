import { HUSD_NAME, HUSD_SERIAL } from "../husd";
import "./husd.css";

export default function HusdIdentity() {
  return (
    <header className="husd-identity">
      <span className="husd-mark" aria-hidden="true">H$</span>
      <span>
        <strong>HUSD</strong>
        <span className="husd-serial">#{HUSD_SERIAL}</span>
        <small>{HUSD_NAME}</small>
      </span>
    </header>
  );
}
