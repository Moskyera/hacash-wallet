/**
 * A fake Tauri IPC layer, for looking at the desktop UI in a plain browser.
 *
 * WHY THIS EXISTS
 * The desktop UI only renders real content once the Rust side answers. Building
 * Tauri to review a card's spacing costs minutes per iteration, so this answers
 * the same commands with fixed data and lets the real components, the real CSS
 * and the real layout render in a browser tab.
 *
 * WHAT IT IS NOT
 * It is not a wallet. Every number here is invented, nothing is signed, nothing
 * reaches a node, and no key exists. It refuses to install itself outside a dev
 * server so it cannot reach a packaged build. `preview.html` is also absent from
 * the production Rollup input, so it is not bundled in the first place.
 */

import type { NodeSupervisorReport } from "../api";
import { WALLET_VERSION } from "../walletVersion";

type InvokeArgs = Record<string, unknown> | undefined;

function previewNode(running: boolean): NodeSupervisorReport {
  const now = Math.floor(Date.now() / 1000);
  return {
    profile: "official_1_4_1",
    state: running ? "ready" : "stopped",
    ours: running,
    can_start: !running,
    can_stop: running,
    headline: running ? "Your node is up to date" : "Your node is stopped",
    detail: "Browser preview with simulated node data. No process runs.",
    binary: {
      path: "HPAY/hacash/fullnode.exe", source: "bundled", version: "full node v1.4.1",
      database_type: 1, searched: [], picked_path: null, picked_problem: null,
    },
    api_url: "http://127.0.0.1:8080", api_port: 8080, p2p_port: 3337,
    api_port_holder: running ? { holder: "our_child", pid: 4200 } : { holder: "nobody" },
    data_dir: "HPAY/chain/mainnet-1.4.1-db1-sled", config_path: "HPAY/node/mainnet-1.4.1-db1-sled.ini",
    config: null, storage_bytes: 8_100_000_000,
    height: running ? 809123 : null, tip_age_seconds: running ? 120 : null,
    tip_timestamp_unix: running ? now - 120 : null, observed_unix: running ? now : null,
    max_tip_age_seconds: running ? 3600 : null, fresh: running ? true : null,
    anchor: running ? "confirmed" : "unknown",
    watching: running ? "Hacash mainnet. Block one matches the pinned hash." : "No chain selected.",
    peer_role: null, peers_total: running ? 12 : null, peers_inbound: null, peers_outbound: null,
    reach: null, exit_code: null, last_error_lines: [], stopped_hard: false, offers: [],
  };
}

const ADDRESS = "1QGpzAdoDJoCYewETU6mNZmaFfd1By4wD2";

/**
 * Figures chosen to sit near the design mockups so the two can be compared side
 * by side, while staying internally consistent: every USD value below is what
 * the wallet's own computePortfolioUsd would derive from these balances and
 * these prices, rather than a number typed in to look good.
 */
const HAC_BALANCE = 1_020_450.25;
const HACD_COUNT = 45_231;
const BTC_WALLET_SATOSHI = 235_012_500;

const HAC_USD = 0.1494;
const HACD_USD = 1.0;
const BTC_USD = 17_928.62;

const RESPONSES: Record<string, unknown> = {
  wallet_status: {
    has_wallet: true,
    locked: false,
    address: ADDRESS,
    security_profile: "Standard",
    node_url: "https://node.hacash.org",
    network_mode: "mainnet",
    l2_enabled: true,
    l2_hub_url: "https://hub.hacash.org",
    channel_id: "ch_2f9a11",
    webauthn_enabled: true,
    l2_bill_count: 3,
    auto_lock_secs: 900,
    seconds_until_lock: 742,
    hardware_signing_mode: "software",
    require_second_factor_above_mei: 0,
    signing_available: true,
    watch_only: false,
    privacy: {
      hide_balances: false,
      hide_addresses: false,
      screen_privacy: true,
      store_tx_history: true,
      clipboard_clear_secs: 30,
      pause_auto_lock_dapp: true,
    },
    dust_whisper: {
      enabled: false,
      relay_urls: [],
      fallback_direct: true,
      auto_start_relay: false,
      relay_bind: "loopback",
      relay_allowlist: [],
    },
    fast_pay_state: "ready",
    fast_pay_message: "Fast Pay channel open and ready to send.",
    legacy_key_derivation: null,
  },

  // The messenger reads these three before it renders anything, and without
  // fixtures the preview answered undefined and the Chat screen threw on
  // `threads.length`. A fixture wallet has no correspondents, so: none.
  messenger_threads: [],
  messenger_messages: [],
  messenger_mark_read: null,

  // Nothing is hosted in a browser tab, and the screen must say so rather than
  // showing an address that would then be handed to somebody.
  wallet_relay_endpoint: {
    hosting: false,
    serving: false,
    listen_addr: null,
    bind: "loopback",
    loopback_only: true,
    port: null,
    own_url: null,
    lan_addr: null,
    lan_url: null,
    idle_reason: "DUST Whisper is off, so this wallet is not hosting a relay.",
    allowlist: [],
    own_address: null,
    served_addresses: [],
    serves_nobody: true,
    transaction_reach:
      "Transactions are not relayed for anybody else. This relay forwards a transaction to your fullnode only when it was submitted from this computer by something that can read this relay's own key file, whatever the bind is set to and whoever is on the address list. Another machine that tries is refused before its payload is even read, and that stays true behind a reverse proxy, where every caller in the world would otherwise look like this computer.",
    relay_urls: [],
  },

  wallet_asset_summary: {
    hac_mei: HAC_BALANCE,
    hacd_count: HACD_COUNT,
    hacd_names: ["MZTKAA", "XPQRSB", "HHJKLC"],
    btc_wallet_satoshi: BTC_WALLET_SATOSHI,
    btc_channel_satoshi: 0,
    native_assets: [{ serial: "1027", amount: "12500000" }],
  },

  wallet_fetch_asset_prices: {
    hac_usd: HAC_USD,
    hacd_usd: HACD_USD,
    btc_usd: BTC_USD,
    source: "coingecko",
    stale: false,
    observed_at_utc: "2026-08-10T12:04:00Z",
  },

  wallet_tx_history: [
    {
      tx_hash: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
      rail: "l1",
      from: "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
      to: ADDRESS,
      amount_mei: 2450,
      summary: "Received from 1MzNY1…zXHzK9",
      timestamp: "2026-08-10 10:24",
      status: "confirmed",
    },
    {
      tx_hash: "b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1",
      rail: "fast_pay",
      from: ADDRESS,
      to: "1FdmvpDsfsPzPTAAKm3xQfzs9YHV3d6XZk",
      amount_mei: 150,
      summary: "Fast Pay to 1Fdmvp…3d6XZk",
      timestamp: "2026-08-10 09:15",
      status: "confirmed",
    },
    {
      tx_hash: "c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2",
      rail: "l1",
      from: ADDRESS,
      to: "18fT8iUWkcsJaKrQRVVad6BtRTt3GteZHa",
      amount_mei: 1200,
      summary: "Sent to 18fT8i…3GteZHa",
      timestamp: "2026-08-09 20:47",
      status: "confirmed",
    },
    {
      tx_hash: "d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3",
      rail: "l1",
      from: ADDRESS,
      to: "1LsQXhqCSocLmn1BFCoemvHfrJmvUZmvUZ",
      amount_mei: 0,
      network_mode: "mainnet",
      asset_serial: "1027",
      asset_amount: "500000",
      summary: "Sent 0.5 HUSD",
      timestamp: "2026-08-09 18:33",
      status: "pending",
    },
  ],

  wallet_fast_pay_status: {
    state: "ready",
    message: "Fast Pay channel open and ready to send.",
  },

  wallet_get_settings: {
    node_url: "https://node.hacash.org",
    node_fallback_urls: [],
    auto_node_failover: true,
    network_mode: "mainnet",
  },

  wallet_platform_security_status: {
    native_biometric_available: false,
    platform: "windows",
  },

  wallet_dapp_wallet: ADDRESS,

  agent_wallet_runtime_status: {
    available: true,
    pilot_enabled: true,
    application_version: WALLET_VERSION.replace(/^v/, ""),
    build_profile: "release",
    error: null,
    wallets: [
      {
        wallet_id: "aw_7f3a2b91",
        address: "1AgentQ4dbXcVvNmR2sTuWxYzAbCdEfGh",
        created_at_unix: 1_746_871_320,
      },
    ],
    connector: {
      phase: "stopped",
      walletId: null,
      endpoint: null,
      lastError: null,
    },
  },

  // Returns one approval or null, never a list. An empty array here reads as
  // truthy and renders the approval panel against a request that is not there.
  wallet_dapp_pending: null,
};

/**
 * Anything the screens ask for that is not listed above.
 *
 * Returns an empty value rather than throwing, so one unlisted command cannot
 * blank the screen being reviewed. Shapes are guessed from the command name.
 */
function fallback(command: string): unknown {
  // Tauri's own plugin surface. get_all_* is iterated by the caller, so an
  // empty list is the only safe empty answer; null crashes the webview module.
  if (/^plugin:\w+\|get_all_/.test(command)) return [];
  if (command.startsWith("plugin:event|")) return 0;
  if (/(_list|_history|_bills|_inbox|summaries|discover)/.test(command)) return [];
  return null;
}

export function installPreviewIpc(): void {
  if (!import.meta.env.DEV) {
    throw new Error("The preview IPC mock must never load outside a dev server.");
  }

  const globalWindow = window as unknown as Record<string, unknown>;
  let nextCallbackId = 1;
  const callbacks = new Map<number, (payload: unknown) => void>();
  let running = false;
  let autoStart = false;

  globalWindow.__TAURI_INTERNALS__ = {
    invoke: async (command: string, args: InvokeArgs) => {
      if (command === "wallet_check_app_update") return { status: "up_to_date" };
      if (command === "wallet_node_auto_start") return autoStart;
      if (command === "wallet_set_node_auto_start") {
        autoStart = args?.enabled === true;
        return;
      }
      if (command === "wallet_node_supervisor_set_binary") throw new Error("File selection requires HPAY Desktop.");
      if (command === "wallet_node_supervisor_start") running = true;
      if (command === "wallet_node_supervisor_stop") running = false;
      if (command.startsWith("wallet_node_supervisor_")) return previewNode(running);
      // Development-only readings let the preview exercise all three ranges.
      if (command === "wallet_portfolio_samples") {
        const now = Date.now();
        return Array.from({ length: 30 * 144 }, (_, i) => {
          const ago = 30 * 144 - i - 1;
          return {
            at_ms: now - ago * 600_000,
            hac: HAC_BALANCE - (Math.floor(ago / 19) * 112 + Math.round(640 * Math.sin(ago / 19))),
            hacd: HACD_COUNT - Math.floor(ago / 900),
            btc_sat: BTC_WALLET_SATOSHI,
          };
        });
      }
      if (command === "wallet_update_privacy_settings") {
        RESPONSES.wallet_status = { ...(RESPONSES.wallet_status as object), privacy: args?.privacy };
        return;
      }
      if (command === "wallet_update_settings") {
        const settings = args?.settings as { node_url: string };
        RESPONSES.wallet_get_settings = settings;
        RESPONSES.wallet_status = { ...(RESPONSES.wallet_status as object), node_url: settings.node_url };
        return;
      }
      const known = Object.prototype.hasOwnProperty.call(RESPONSES, command);
      // Kept visible: the point of the harness is knowing which screen data is
      // fixture and which command has no fixture behind it yet.
      console.info(`[preview ipc] ${command}${known ? "" : " (no fixture, empty reply)"}`, args ?? {});
      return known ? RESPONSES[command] : fallback(command);
    },
    transformCallback: (callback: (payload: unknown) => void) => {
      const id = nextCallbackId++;
      callbacks.set(id, callback);
      return id;
    },
    metadata: { currentWindow: { label: "main" }, currentWebview: { label: "main" } },
    plugins: {},
  };

  // The event plugin reaches for this by name when a listener is torn down.
  // Without it every unmount throws and React unmounts the tree it was in.
  globalWindow.__TAURI_EVENT_PLUGIN_INTERNALS__ = {
    unregisterListener: (_event: string, id: number) => {
      callbacks.delete(id);
      return Promise.resolve();
    },
  };
}

/**
 * Seeds the price cache the shared UI reads on mount, so the portfolio card has
 * a price on the very first paint instead of after a round trip.
 */
export function seedPreviewPriceCache(): void {
  window.localStorage.setItem(
    "hacash.wallet.asset-prices.v1",
    JSON.stringify({
      version: 1,
      prices: {
        hacUsd: HAC_USD,
        hacdUsd: HACD_USD,
        btcUsd: BTC_USD,
        source: "coingecko",
        stale: false,
        observedAtUtc: new Date().toISOString(),
      },
    }),
  );
  // Open straight into My Wallet rather than the space-choice screen.
  window.localStorage.setItem("hpay.wallet-space.v1", "personal");
}
