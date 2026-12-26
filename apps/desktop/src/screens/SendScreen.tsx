import { useEffect, useState } from "react";
import { AssetSummary, HubFeePayer, L1FeeSpeed, SendPreview, WalletStatus } from "../api";
import type { PaymentQrPayload } from "../paymentQr";
import BtcSendPanel from "../components/BtcSendPanel";
import HacdSendPanel from "../components/HacdSendPanel";
import NativeAssetSendPanel from "../components/NativeAssetSendPanel";
import PaymentQrScanner from "../components/PaymentQrScanner";
import { maskAddress, formatHacMei } from "../privacy";
import {
  formatServiceFeeRate,
  L1_FEE_SPEEDS,
  l1FeeSpeedDetail,
  l1FeeSpeedLabel,
  railBadgeClass,
} from "../fastPayUi";
import {
  officialNodePlaintextDisclosure,
  plainSendBlockedButtonLabel,
  plainSendBlockedNotice,
  type PaymentAsset,
} from "@hacash/wallet-ui";
import { greekBlockedNotice, greekHttpDisclosure, useDesktopText } from "../desktopCopy";
import type { Screen, WalletAsset } from "./types";

type Props = {
  initialAsset?: WalletAsset;
  onAssetConsumed?: () => void;
  active: boolean;
  status: WalletStatus | null;
  assets: AssetSummary | null;
  hideBalances: boolean;
  hideAddresses: boolean;
  fastPayReady: boolean;
  nativeBioAvailable: boolean;
  busy: boolean;
  setBusy: (b: boolean) => void;
  sendTo: string;
  setSendTo: (v: string) => void;
  sendAmount: string;
  setSendAmount: (v: string) => void;
  sendHubFeePayer: HubFeePayer;
  sendForceL1: boolean;
  setSendForceL1: (v: boolean) => void;
  sendL1FeeSpeed: L1FeeSpeed;
  setSendL1FeeSpeed: (v: L1FeeSpeed) => void;
  sendServiceFeeEnabled: boolean;
  setSendServiceFeeEnabled: (v: boolean) => void;
  serviceFeeRate: number;
  showSendOptions: boolean;
  setShowSendOptions: (v: boolean | ((prev: boolean) => boolean)) => void;
  sendQrScanOpen: boolean;
  setSendQrScanOpen: (v: boolean | ((prev: boolean) => boolean)) => void;
  preview: SendPreview | null;
  clearPreview: () => void;
  persistSendPreferences: (
    hubFeePayer: HubFeePayer,
    forceL1: boolean,
    l1FeeSpeed?: L1FeeSpeed,
    serviceFeeEnabled?: boolean,
  ) => Promise<void>;
  onPaymentQr: (payload: PaymentQrPayload) => void;
  onPreviewSend: (speedOverride?: L1FeeSpeed) => void;
  onConfirmSend: () => void;
  onNavigate: (screen: Screen) => void;
  onNotify: (msg: string, kind: "error" | "info" | "success") => void;
  onSent: () => Promise<void>;
};

export default function SendScreen({
  initialAsset = "HAC", onAssetConsumed,
  active,
  status,
  assets,
  hideBalances,
  hideAddresses,
  fastPayReady,
  nativeBioAvailable,
  busy,
  setBusy,
  sendTo,
  setSendTo,
  sendAmount,
  setSendAmount,
  sendHubFeePayer,
  sendForceL1,
  setSendForceL1,
  sendL1FeeSpeed,
  setSendL1FeeSpeed,
  sendServiceFeeEnabled,
  setSendServiceFeeEnabled,
  serviceFeeRate,
  showSendOptions,
  setShowSendOptions,
  sendQrScanOpen,
  setSendQrScanOpen,
  preview,
  clearPreview,
  persistSendPreferences,
  onPaymentQr,
  onPreviewSend,
  onConfirmSend,
  onNavigate,
  onNotify,
  onSent,
}: Props) {
  const tr = useDesktopText();
  const [sendAsset, setSendAsset] = useState<PaymentAsset | "HUSD">(
    initialAsset === "HUSD" && status?.network_mode !== "mainnet" ? "HAC" : initialAsset,
  );
  useEffect(() => { if (initialAsset !== "HAC") onAssetConsumed?.(); }, [initialAsset, onAssetConsumed]);
  /**
   * The condition that stops this screen, known before anything is typed.
   *
   * `wallet_prepare_send_hac` reaches `require_online_signing_transport` and
   * fails, and `formatInvokeError` hands the raw core string to a toast. That
   * happened AFTER an address and an amount, and the toast said only "mainnet
   * signing requires HTTPS, except for a node on this same device".
   *
   * Nothing here decides whether the send is allowed. The core still enforces
   * the rule at prepare time and again at the signing boundary, and this is a
   * deliberate mirror of `validate_signing_node_url` used only to say so first.
   * Nobody is refused after the fact for something the app already knew.
   */
  const sendBlocked = plainSendBlockedNotice(status?.node_url, status?.network_mode);
  const sendBlockedLabel = plainSendBlockedButtonLabel(status?.node_url, status?.network_mode);
  /**
   * The cost of the one node this send IS allowed through.
   *
   * `validate_l1_payment_node_url` permits an ordinary payment via the official
   * endpoint as a single named exception, so this screen must not block it. It
   * must not go quiet about it either: the connection is readable and the fee
   * is the node's own number, and both are stated here rather than discovered.
   */
  const plaintextCost = officialNodePlaintextDisclosure(status?.node_url, status?.network_mode);
  const showL1FeeSpeed =
    sendForceL1 || !fastPayReady || preview?.plan.rail === "L1OnChain";

  const pickL1FeeSpeed = (speed: L1FeeSpeed) => {
    setSendL1FeeSpeed(speed);
    void persistSendPreferences(sendHubFeePayer, sendForceL1, speed);
    if (preview && sendTo.trim() && sendAmount.trim()) {
      onPreviewSend(speed);
      return;
    }
    clearPreview();
  };

  return (
    <section className="panel">
      <h2>{tr("Send", "Αποστολή")}</h2>
      {sendBlocked ? (
        <div className="alert" role="note">
          <p>{tr(sendBlocked, greekBlockedNotice(status?.node_url))}</p>
          <button type="button" onClick={() => onNavigate("settings")}>
            {tr("Open Settings", "Άνοιγμα ρυθμίσεων")}
          </button>
        </div>
      ) : null}
      {plaintextCost ? (
        <div className="alert" role="note">
          <p>{tr(plaintextCost, greekHttpDisclosure)}</p>
          <button type="button" onClick={() => onNavigate("settings")}>
            {tr("Open Settings", "Άνοιγμα ρυθμίσεων")}
          </button>
        </div>
      ) : null}
      <div className="display-toggle send-asset-toggle">
        <button
          type="button"
          className={sendAsset === "HAC" ? "selected" : ""}
          onClick={() => {
            setSendAsset("HAC");
            clearPreview();
          }}
        >
          HAC
        </button>
        <button
          type="button"
          className={sendAsset === "HACD" ? "selected" : ""}
          onClick={() => {
            setSendAsset("HACD");
            clearPreview();
          }}
        >
          HACD
        </button>
        {status?.network_mode === "mainnet" && (
          <button
            type="button"
            className={sendAsset === "HUSD" ? "selected" : ""}
            aria-pressed={sendAsset === "HUSD"}
            disabled={busy}
            onClick={() => {
              setSendAsset("HUSD");
              clearPreview();
            }}
          >
            HUSD
          </button>
        )}
        <button
          type="button"
          className={sendAsset === "BTC" ? "selected" : ""}
          onClick={() => {
            setSendAsset("BTC");
            clearPreview();
          }}
        >
          BTC
        </button>
        <button
          type="button"
          className={sendAsset === "HIP20" ? "selected" : ""}
          onClick={() => {
            setSendAsset("HIP20");
            clearPreview();
          }}
        >
          HIP-20
        </button>
      </div>

      {sendAsset === "HIP20" || sendAsset === "HUSD" ? (
        <NativeAssetSendPanel
          key={`${sendAsset}-${status?.network_mode}-${status?.address}`}
          active={active}
          mode={sendAsset}
          networkMode={status?.network_mode}
          address={status?.address}
          blocked={!!sendBlocked}
          assets={assets?.native_assets_available === false ? undefined : assets?.native_assets}
          busy={busy}
          setBusy={setBusy}
          nativeBioAvailable={nativeBioAvailable}
          watchOnly={!!status?.watch_only}
          hideBalances={hideBalances}
          hideAddresses={hideAddresses}
          onNotify={onNotify}
          onSent={onSent}
        />
      ) : sendAsset === "BTC" ? (
        <BtcSendPanel
          active={active && sendAsset === "BTC"}
          busy={busy}
          setBusy={setBusy}
          nativeBioAvailable={nativeBioAvailable}
          hideAddresses={hideAddresses}
          watchOnly={!!status?.watch_only}
          btcSatoshi={assets?.btc_wallet_satoshi ?? null}
          hideBalances={hideBalances}
          onNotify={onNotify}
          onSent={onSent}
        />
      ) : sendAsset === "HACD" ? (
        <HacdSendPanel
          active={active && sendAsset === "HACD"}
          busy={busy}
          setBusy={setBusy}
          nativeBioAvailable={nativeBioAvailable}
          hideAddresses={hideAddresses}
          watchOnly={!!status?.watch_only}
          hacdCount={assets?.hacd_count ?? null}
          hideBalances={hideBalances}
          onNotify={onNotify}
          onSent={onSent}
        />
      ) : (
        <>
          {!status?.watch_only && (
            <>
              <button
                type="button"
                className="collapse-toggle"
                onClick={() => {
                  setSendQrScanOpen((v) => !v);
                  clearPreview();
                }}
              >
                {sendQrScanOpen ? "▾" : "▸"} Scan QR payment
              </button>
              {sendQrScanOpen && (
                <PaymentQrScanner
                  onDetected={(payload) => void onPaymentQr(payload)}
                  onError={(msg) => onNotify(msg, "error")}
                  disabled={busy}
                />
              )}
            </>
          )}
          <div
            className={`fp-send-strip ${fastPayReady && !sendForceL1 ? "fp-send-on" : "fp-send-off"}`}
          >
            <span className="fp-send-label">Route for this wallet:</span>
            <span
              className={`fp-send-badge ${fastPayReady && !sendForceL1 ? "fp-send-badge-on" : "fp-send-badge-off"}`}
            >
              {sendForceL1
                ? "On-chain (forced)"
                : fastPayReady
                  ? "Fast Pay ON"
                  : "Fast Pay OFF (on-chain)"}
            </span>
            <button
              type="button"
              className="linkish"
              onClick={() => {
                clearPreview();
                onNavigate("fastpay");
              }}
            >
              Change
            </button>
          </div>
          <label>Recipient address</label>
          <input
            value={sendTo}
            onChange={(e) => {
              clearPreview();
              setSendTo(e.target.value);
            }}
            placeholder="1ABC..."
          />
          <label>Amount (HAC)</label>
          <input
            value={sendAmount}
            onChange={(e) => {
              clearPreview();
              setSendAmount(e.target.value);
            }}
            placeholder="10"
            type="number"
            min="0"
            step="0.001"
          />

          <button
            type="button"
            className="collapse-toggle"
            onClick={() => setShowSendOptions((v) => !v)}
          >
            {showSendOptions ? "▾" : "▸"} Payment options
          </button>
          {showSendOptions && (
            <div className="send-options-card">
              <p className="muted small-note">
                Fast Pay has no network fee and no wallet service fee.
              </p>
              <label className="option-choice">
                <input
                  type="checkbox"
                  checked={sendForceL1}
                  onChange={(e) => {
                    const force = e.target.checked;
                    setSendForceL1(force);
                    clearPreview();
                    void persistSendPreferences(sendHubFeePayer, force);
                  }}
                />
                <span>Force on-chain (skip Fast Pay)</span>
              </label>
              <div className="option-choice" role="note">
                <span>
                  On-chain wallet service fee: {formatServiceFeeRate(serviceFeeRate)} of amount.
                  It is included in the signed L1 transaction.
                </span>
              </div>
            </div>
          )}

          {showL1FeeSpeed ? (
            <div className="l1-fee-section">
              <h4>On-chain network fee</h4>
              <div className="display-toggle l1-fee-toggle">
                {L1_FEE_SPEEDS.map((speed) => {
                  const tierFee = preview?.plan.l1_fee_tiers?.find((t) => t.speed === speed)?.fee_mei;
                  const label = l1FeeSpeedLabel(speed);
                  return (
                    <button
                      key={speed}
                      type="button"
                      className={sendL1FeeSpeed === speed ? "selected" : ""}
                      disabled={busy}
                      onClick={() => pickL1FeeSpeed(speed)}
                    >
                      {tierFee != null ? `${label} ~${formatHacMei(tierFee)}` : label}
                    </button>
                  );
                })}
              </div>
              <p className="muted small-note">{l1FeeSpeedDetail(sendL1FeeSpeed)}</p>
              {!sendForceL1 && fastPayReady && preview?.plan.rail !== "L1OnChain" ? (
                <p className="muted small-note">
                  Used when this payment routes on-chain instead of Fast Pay.
                </p>
              ) : null}
            </div>
          ) : null}

          <button
            className="primary"
            disabled={busy || !sendTo || !sendAmount || sendBlockedLabel != null}
            onClick={() => onPreviewSend()}
          >
            {sendBlockedLabel ?? "Continue"}
          </button>
          {preview && (
            <div className="preview-card">
              <h3>Review & confirm</h3>
              <div className={railBadgeClass(preview.plan.rail)}>{preview.plan.rail_label}</div>
              <p className="muted">{preview.plan.rail_detail}</p>
              {preview.plan.fast_pay_declined ? (
                <p className="alert" role="note">
                  Fast Pay is set up but is not carrying this payment:{" "}
                  {preview.plan.fast_pay_declined}
                </p>
              ) : null}
              {preview.plan.fee_estimate_degraded ? (
                <p className="alert" role="note">
                  {preview.plan.fee_estimate_degraded}
                </p>
              ) : null}
              <p>
                <strong>{formatHacMei(preview.amount_mei)} HAC</strong> →{" "}
                <code>{maskAddress(preview.to, hideAddresses)}</code>
              </p>
              <ul className="send-meta">
                <li>
                  <strong>Amount:</strong> {formatHacMei(preview.amount_mei)} HAC
                </li>
                {preview.plan.rail === "L2Fast" ? (
                  <li>
                    <strong>Fast Pay fee:</strong> 0 HAC
                  </li>
                ) : (
                  <>
                    <li>
                      <strong>Network fee:</strong>{" "}
                      {formatHacMei(preview.plan.fee_breakdown.l1_fee_mei ?? 0)} HAC (
                      {l1FeeSpeedLabel(sendL1FeeSpeed)})
                    </li>
                    <li>
                      <div className="display-toggle l1-fee-toggle" style={{ marginTop: 8 }}>
                        {L1_FEE_SPEEDS.map((speed) => {
                          const tier = preview.plan.l1_fee_tiers?.find((t) => t.speed === speed);
                          const label = l1FeeSpeedLabel(speed);
                          return (
                            <button
                              key={speed}
                              type="button"
                              className={sendL1FeeSpeed === speed ? "selected" : ""}
                              disabled={busy}
                              onClick={() => pickL1FeeSpeed(speed)}
                            >
                              {tier
                                ? `${label} ~${formatHacMei(tier.fee_mei)}`
                                : label}
                            </button>
                          );
                        })}
                      </div>
                    </li>
                  </>
                )}
                {(preview.plan.fee_breakdown.service_fee_mei ?? 0) > 0 ? (
                  <li>
                    <strong>Service fee:</strong>{" "}
                    {formatHacMei(preview.plan.fee_breakdown.service_fee_mei ?? 0)} HAC (
                    {formatServiceFeeRate(preview.plan.fee_breakdown.service_fee_rate)})
                    {preview.plan.fee_breakdown.service_fee_treasury ? (
                      <>
                        {" "}
                        →{" "}
                        <code>
                          {maskAddress(preview.plan.fee_breakdown.service_fee_treasury, hideAddresses)}
                        </code>
                      </>
                    ) : null}
                  </li>
                ) : null}
                <li>
                  <strong>You pay:</strong> {formatHacMei(preview.plan.fee_breakdown.payer_debit_mei)} HAC
                </li>
                <li>
                  <strong>Recipient receives:</strong>{" "}
                  {formatHacMei(preview.plan.fee_breakdown.recipient_credit_mei)} HAC
                </li>
                <li>
                  <strong>From:</strong> <code>{maskAddress(preview.from, hideAddresses)}</code>
                </li>
              </ul>
              {preview.plan.rail === "L1OnChain" && !fastPayReady && (
                <div className="info-box">
                  <p>This payment will use on-chain. Enable Fast Pay for instant sends next time.</p>
                  <button type="button" disabled={busy} onClick={() => onNavigate("fastpay")}>
                    Open Fast Pay tab
                  </button>
                </div>
              )}
              {preview.hip23.errors.length > 0 && (
                <div className="alert">
                  <strong>Istanbul transaction safety errors</strong>
                  <ul>
                    {preview.hip23.errors.map((e) => (
                      <li key={e}>{e}</li>
                    ))}
                  </ul>
                </div>
              )}
              {preview.hip23.warnings.length > 0 && (
                <div className="warn-box">
                  <strong>Istanbul transaction safety warnings</strong>
                  <ul>
                    {preview.hip23.warnings.map((w) => (
                      <li key={w}>{w}</li>
                    ))}
                  </ul>
                </div>
              )}
              {status?.security_profile === "paranoid" && status.webauthn_enabled && (
                <p className="muted">
                  Paranoid mode: WebAuthn (YubiKey / Windows Hello) required before signing.
                </p>
              )}
              <button
                type="button"
                className="primary"
                disabled={busy || !preview.hip23.ok}
                onClick={onConfirmSend}
              >
                {busy ? "Sending…" : "Confirm & send"}
              </button>
            </div>
          )}
          <p className="muted small-note">
            Quantum (Type 4) sends are on the{" "}
            <button type="button" className="linkish" onClick={() => onNavigate("quantum")}>
              Quantum
            </button>{" "}
            tab.
          </p>
        </>
      )}
    </section>
  );
}
