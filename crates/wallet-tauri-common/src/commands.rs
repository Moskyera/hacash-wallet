//! Shared Tauri commands backed by `hacash-wallet-core`.

use hacash_wallet_core::hardware::HardwareSigningMode;
use hacash_wallet_core::node_discovery::{
    NodeDiscoveryReport, NodeDiscoverySnapshot, discover_node_snapshot,
};
use hacash_wallet_core::security::SecurityProfile;
use hacash_wallet_core::{PrivacySettings, WalletService, WalletSettings};
use serde::Serialize;
use tauri::{AppHandle, State};
use zeroize::Zeroizing;

use crate::state::{AppState, WALLET_BUSY_RETRY};

/// Put the embedded relay back in step with the wallet it belongs to.
///
/// Called after anything that moves one of the two things the relay is built
/// from: the node it forwards to, and the address it carries mail for. The
/// second was not called at all, and that was a real divergence rather than a
/// tidiness point - `wallet_create` and `wallet_reset` change the owner
/// address, the Privacy screen recomputed the served list from that address the
/// instant it moved, and the socket went on enforcing the list it was started
/// with. After a reset the screen therefore said "this relay will carry mail
/// for nobody" while the relay was still carrying mail for the deleted
/// wallet's address. `relay_endpoint` now reads the enforced list off the
/// running relay so it can no longer print a list nothing is enforcing, and
/// this makes the relay follow the wallet so the two do not need to disagree in
/// the first place.
pub(crate) async fn sync_relay_after_wallet_identity_change<R: tauri::Runtime>(
    app: &AppHandle<R>,
) -> Result<(), String> {
    sync_relay_after_node_change(app).await
}

async fn sync_relay_after_node_change<R: tauri::Runtime>(app: &AppHandle<R>) -> Result<(), String> {
    #[cfg(feature = "desktop")]
    {
        return crate::desktop_relay::sync_managed_relay(app).await;
    }
    #[cfg(not(feature = "desktop"))]
    {
        let _ = app;
        Ok(())
    }
}

pub(crate) async fn clear_native_biometric_secret(app: &AppHandle) -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        crate::android_native::biometric_clear(app).await
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Ok(())
    }
}

fn require_exact_wallet_address(
    expected: Option<String>,
    confirmation: &str,
) -> Result<(), String> {
    let expected = expected.ok_or_else(|| "wallet has no signing address".to_string())?;
    if confirmation != expected {
        return Err("wallet reset confirmation does not match the current wallet address".into());
    }
    Ok(())
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PassphraseChangeOutcome {
    pub biometric_unlock_disabled: bool,
    pub native_biometric_secret_cleared: bool,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResetWalletKind {
    Signing,
    WatchOnly,
}

fn authorize_wallet_reset(
    svc: &mut WalletService,
    current_passphrase: Option<&str>,
    confirmation_address: &str,
) -> Result<ResetWalletKind, String> {
    let status = svc.status();
    let kind = if status.watch_only {
        ResetWalletKind::WatchOnly
    } else {
        let passphrase = current_passphrase
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                "current passphrase is required to reset a signing wallet".to_string()
            })?;
        svc.verify_wallet_passphrase(passphrase)
            .map_err(|error| error.to_string())?;
        ResetWalletKind::Signing
    };
    require_exact_wallet_address(status.address, confirmation_address)?;
    Ok(kind)
}

#[cfg(test)]
mod destructive_confirmation_tests {
    use super::require_exact_wallet_address;

    const ADDRESS: &str = "18fT8iUWkcsJaKrQRVVad6BtRTt3GteZHa";

    #[test]
    fn reset_confirmation_is_exact_and_has_no_normalization_bypass() {
        assert!(require_exact_wallet_address(Some(ADDRESS.into()), ADDRESS).is_ok());
        for rejected in [
            "",
            "18ft8iuwkcsjakrqrvvad6btrtt3gtezha",
            " 18fT8iUWkcsJaKrQRVVad6BtRTt3GteZHa",
            "18fT8iUWkcsJaKrQRVVad6BtRTt3GteZHa ",
        ] {
            assert!(require_exact_wallet_address(Some(ADDRESS.into()), rejected).is_err());
        }
        assert!(require_exact_wallet_address(None, ADDRESS).is_err());
    }
}

async fn discover_and_commit_nodes(
    state: &State<'_, AppState>,
    snapshot: NodeDiscoverySnapshot,
) -> Result<NodeDiscoveryReport, String> {
    // Never hold the process-wide wallet lock while probing remote nodes.
    let report = discover_node_snapshot(&snapshot).await;
    let mut svc = state.inner.lock().await;
    svc.commit_node_discovery(&snapshot, report)
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn wallet_status(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let mut svc = state
        .inner
        .try_lock()
        .map_err(|_| WALLET_BUSY_RETRY.to_string())?;
    serde_json::to_value(svc.status()).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_create<R: tauri::Runtime>(
    passphrase: String,
    app: AppHandle<R>,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let passphrase = Zeroizing::new(passphrase);
    let address = {
        let mut svc = state.inner.lock().await;
        svc.create_wallet(&passphrase).map_err(|e| e.to_string())?
    };
    // The new owner is now one of the addresses this machine's relay is for,
    // and the relay has to be told before anything quotes the list back.
    sync_relay_after_node_change(&app).await?;
    Ok(address)
}

#[tauri::command]
pub async fn wallet_import<R: tauri::Runtime>(
    seed: String,
    passphrase: String,
    expected_address: String,
    app: AppHandle<R>,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let seed = Zeroizing::new(seed);
    let passphrase = Zeroizing::new(passphrase);
    let address = {
        let mut svc = state.inner.lock().await;
        svc.import_wallet(&seed, &passphrase, &expected_address)
            .map_err(|e| e.to_string())?
    };
    sync_relay_after_node_change(&app).await?;
    Ok(address)
}

#[tauri::command]
pub fn wallet_unlock(passphrase: String, state: State<'_, AppState>) -> Result<String, String> {
    let passphrase = Zeroizing::new(passphrase);
    let mut svc = state.inner.blocking_lock();
    let address = svc.unlock(&passphrase).map_err(|e| e.to_string())?;
    crate::backup_commands::refresh_recovery(&mut svc, &passphrase);
    Ok(address)
}

#[tauri::command]
pub fn wallet_lock(state: State<'_, AppState>) -> Result<(), String> {
    let mut svc = state.inner.blocking_lock();
    svc.lock();
    Ok(())
}

#[tauri::command]
pub async fn wallet_balance(app: AppHandle, state: State<'_, AppState>) -> Result<f64, String> {
    let (first, discovery_snapshot) = {
        let mut svc = state.inner.lock().await;
        let result = svc.balance_mei().await;
        (result, svc.node_discovery_snapshot())
    };
    match first {
        Ok(balance) => Ok(balance),
        Err(first)
            if matches!(
                first,
                hacash_wallet_core::WalletError::Node(_)
                    | hacash_wallet_core::WalletError::NodeHttpStatus { .. }
            ) =>
        {
            let report = discover_and_commit_nodes(&state, discovery_snapshot).await?;
            if !report.switched {
                return Err(first.to_string());
            }
            sync_relay_after_node_change(&app).await?;
            let mut svc = state.inner.lock().await;
            svc.balance_mei().await.map_err(|e| e.to_string())
        }
        Err(error) => Err(error.to_string()),
    }
}

#[tauri::command]
pub async fn wallet_portfolio_samples(
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let rows = state
        .inner
        .lock()
        .await
        .portfolio_samples()
        .map_err(|e| e.to_string())?;
    serde_json::to_value(rows).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_asset_summary(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let (first, discovery_snapshot) = {
        let mut svc = state.inner.lock().await;
        let result = svc.asset_summary().await;
        (result, svc.node_discovery_snapshot())
    };
    let summary = match first {
        Ok(summary) => summary,
        Err(first)
            if matches!(
                first,
                hacash_wallet_core::WalletError::Node(_)
                    | hacash_wallet_core::WalletError::NodeHttpStatus { .. }
            ) =>
        {
            let report = discover_and_commit_nodes(&state, discovery_snapshot).await?;
            if !report.switched {
                return Err(first.to_string());
            }
            sync_relay_after_node_change(&app).await?;
            let mut svc = state.inner.lock().await;
            svc.asset_summary().await.map_err(|e| e.to_string())?
        }
        Err(error) => return Err(error.to_string()),
    };
    serde_json::to_value(summary).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_node_capabilities(
    state: State<'_, AppState>,
) -> Result<hacash_wallet_core::NodeCapabilities, String> {
    let node_url = {
        let svc = state.inner.lock().await;
        svc.get_settings().node_url
    };
    let node =
        hacash_wallet_core::node::NodeClient::new(node_url).map_err(|error| error.to_string())?;
    node.capabilities().await.map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn wallet_inspect_address(
    address: String,
    network_mode: Option<String>,
    state: State<'_, AppState>,
) -> Result<hacash_wallet_core::ParsedAddress, String> {
    let configured_mode = {
        let svc = state.inner.lock().await;
        svc.get_settings().network_mode
    };
    let mode = network_mode.unwrap_or(configured_mode);
    if !matches!(
        mode.as_str(),
        hacash_wallet_core::address::MAINNET | hacash_wallet_core::address::TESTNET
    ) {
        return Err("network_mode must be mainnet or testnet".into());
    }
    hacash_wallet_core::parse_address(&address, &mode).map_err(|error| error.to_string())
}

#[tauri::command]
pub fn wallet_inspect_transaction(
    body_hex: String,
    expected_chain_id: Option<u32>,
) -> Result<hacash_wallet_core::tx_binding::CanonicalTransaction, String> {
    hacash_wallet_core::tx_binding::inspect_transaction(&body_hex, expected_chain_id)
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn wallet_get_settings(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let svc = state.inner.blocking_lock();
    let mut settings = svc.get_settings().clone();
    // Legacy Quantum key material must never cross IPC into JavaScript.
    settings.quantum_keystore_json = None;
    serde_json::to_value(settings).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_update_settings(
    settings: WalletSettings,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    {
        let mut svc = state.inner.lock().await;
        svc.update_settings(settings).map_err(|e| e.to_string())?;
    }
    sync_relay_after_node_change(&app).await
}

#[tauri::command]
pub async fn wallet_reset(
    current_passphrase: Option<String>,
    confirmation_address: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let current_passphrase = current_passphrase.map(Zeroizing::new);
    let initial_kind = {
        let mut svc = state.inner.lock().await;
        authorize_wallet_reset(
            &mut svc,
            current_passphrase.as_ref().map(|value| value.as_str()),
            &confirmation_address,
        )?
    };

    // Do not delete the vault while an obsolete unlock secret remains in the
    // Android Keystore. A native cleanup failure leaves the wallet intact.
    clear_native_biometric_secret(&app).await?;

    let mut svc = state.inner.lock().await;
    // Re-authorize after releasing the mutex for native I/O. This catches an
    // address, passphrase, or watch-only/signing-mode change before deletion.
    let final_kind = authorize_wallet_reset(
        &mut svc,
        current_passphrase.as_ref().map(|value| value.as_str()),
        &confirmation_address,
    )?;
    if final_kind != initial_kind {
        return Err("wallet changed while reset authorization was in progress".into());
    }
    svc.reset_wallet().map_err(|e| e.to_string())?;
    drop(svc);
    // The address this relay was carrying mail for has just been deleted. Stop
    // carrying it: without this the socket went on serving the deleted wallet
    // while the screen said it served nobody.
    sync_relay_after_node_change(&app).await
}

#[tauri::command]
pub async fn wallet_chain_history(
    state: State<'_, AppState>,
    cursor: Option<hacash_wallet_core::wallet::chain_history::Cursor>,
) -> Result<hacash_wallet_core::wallet::chain_history::Page, String> {
    let reader = state
        .inner
        .lock()
        .await
        .transfer_reader()
        .map_err(|e| e.to_string())?;
    let page = tokio::time::timeout(std::time::Duration::from_secs(30), reader.page(cursor))
        .await
        .map_err(|_| "History scan timed out".to_string())?
        .map_err(|e| e.to_string())?;
    state
        .inner
        .lock()
        .await
        .finish_transfer_page(reader, page)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_tx_history(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let (node, mut hashes) = state.inner.lock().await.pending_asset_queries();
    // No wallet mutex during I/O. Offline queries leave the record pending.
    // Rotate batches so a stuck transaction cannot starve the rest of the history.
    if hashes.len() > 5 {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let offset = NEXT.fetch_add(5, Ordering::Relaxed) % hashes.len();
        hashes.rotate_left(offset);
        hashes.truncate(5);
    }
    let mut tasks = tokio::task::JoinSet::new();
    for hash in hashes {
        let node = node.clone();
        tasks.spawn(async move {
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                node.asset_tx_mined(&hash),
            )
            .await
            .ok()?
            .ok()?
            .then_some(hash)
        });
    }
    while let Some(outcome) = tasks.join_next().await {
        if let Ok(Some(hash)) = outcome {
            state
                .inner
                .lock()
                .await
                .confirm_asset_history(node.base_url(), &hash)
                .map_err(|e| e.to_string())?;
        }
    }
    let svc = state.inner.lock().await;
    serde_json::to_value(svc.tx_history()).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_fast_pay_status(
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let svc = state.inner.lock().await;
    let status = svc.fast_pay_status().await.map_err(|e| e.to_string())?;
    serde_json::to_value(status).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_fast_pay_inbox(
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let mut svc = state.inner.lock().await;
    let inbox = svc.fast_pay_inbox().await.map_err(|e| e.to_string())?;
    serde_json::to_value(inbox).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_accept_fast_pay(
    payment_id: String,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let mut svc = state.inner.lock().await;
    let result = svc
        .accept_fast_pay(&payment_id)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::to_value(result).map_err(|e| e.to_string())
}
#[tauri::command]
pub async fn wallet_enable_fast_pay(
    deposit_mei: Option<f64>,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let mut svc = state.inner.lock().await;
    let status = svc
        .enable_fast_pay(deposit_mei)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::to_value(status).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_ping_node(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let svc = state.inner.lock().await;
    let url = svc.get_settings().node_url.clone();
    svc.ping_node()
        .await
        .map_err(|e| format!("{e} (node: {url})"))
        .and_then(|v| serde_json::to_value(v).map_err(|e| e.to_string()))
}

#[tauri::command]
pub async fn wallet_fetch_asset_prices() -> Result<hacash_wallet_core::SpotPrices, String> {
    hacash_wallet_core::fetch_spot_prices()
        .await
        .map_err(|error| error.to_string())
}
#[tauri::command]
pub async fn wallet_ping_node_url(
    node_url: Option<String>,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    use hacash_wallet_core::node::NodeClient;
    use hacash_wallet_core::settings::validate_node_url;

    let url = match node_url {
        Some(url) => validate_node_url(&url).map_err(|e| e.to_string())?,
        None => {
            let svc = state.inner.lock().await;
            svc.get_settings().node_url.clone()
        }
    };
    NodeClient::new(url.clone())
        .map_err(|error| error.to_string())?
        .ping()
        .await
        .map_err(|e| format!("{e} (node: {url})"))
        .and_then(|v| serde_json::to_value(v).map_err(|e| e.to_string()))
}

#[tauri::command]
pub async fn wallet_discover_nodes(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let snapshot = {
        let svc = state.inner.lock().await;
        svc.node_discovery_snapshot()
    };
    let report = discover_and_commit_nodes(&state, snapshot).await?;
    if report.switched {
        sync_relay_after_node_change(&app).await?;
    }
    serde_json::to_value(report).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_hub_health(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let svc = state.inner.lock().await;
    match svc.hub_health().await.map_err(|e| e.to_string())? {
        Some(h) => serde_json::to_value(h).map_err(|e| e.to_string()),
        None => Ok(serde_json::Value::Null),
    }
}

#[tauri::command]
pub async fn wallet_discover_hubs(
    hub_url: Option<String>,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    // The URL the person has typed but not yet saved. Discovery used to read
    // only the saved setting, so the field the panel told them to paste into
    // was the one thing the scan skipped.
    let typed: Vec<String> = hub_url.into_iter().collect();
    let svc = state.inner.lock().await;
    let report = svc.discover_hubs(&typed).await.map_err(|e| e.to_string())?;
    serde_json::to_value(report).map_err(|e| e.to_string())
}

/// Read one Hub's own `/v1/health` and `/v1/readiness/mainnet` and return them
/// verbatim, so a person choosing a Hub sees that Hub answering for itself
/// rather than this build's compile-time ceilings.
///
/// Read-only. Saves nothing and authorizes nothing; the readiness document is
/// re-fetched and re-gated at the signing boundary regardless of what this
/// returned.
#[tauri::command]
pub async fn wallet_hub_declaration(
    hub_url: String,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let svc = state.inner.lock().await;
    let declaration = svc.hub_declaration(&hub_url).await;
    serde_json::to_value(declaration).map_err(|e| e.to_string())
}

/// Run the read-only mainnet preflight for the native ChannelPay rail with a
/// close voucher, and return the whole report.
///
/// Read-only, and it stays that way by never calling a function that can
/// write: five GETs and a pure judgement. It signs nothing, unlocks nothing,
/// mutates nothing and broadcasts nothing, and it does not require an unlocked
/// wallet.
///
/// Every argument is optional and falls back to what this wallet already
/// holds. A missing one yields a red item with a reason rather than an error,
/// because a preflight that throws tells a person less than one that reports.
///
/// This exists because the only preflight before it checked the HVM
/// shared-registry rail - `features.hvm`, `contract_state_leasing`, actions
/// 40/41/44, and a verified on-chain registry deployment - which the native
/// rail never touches, and it was reachable only through `cargo run`. A wallet
/// owner has an app, not a toolchain.
#[tauri::command]
pub async fn wallet_native_rail_preflight(
    node_url: Option<String>,
    hub_url: Option<String>,
    hub_address: Option<String>,
    owner_address: Option<String>,
    channel_deposit_hac: String,
    payment_hac: String,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let svc = state.inner.lock().await;
    let report = svc
        .native_rail_preflight(
            node_url,
            hub_url,
            hub_address,
            owner_address,
            channel_deposit_hac,
            payment_hac,
        )
        .await;
    serde_json::to_value(report).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_change_passphrase(
    old_passphrase: String,
    new_passphrase: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<PassphraseChangeOutcome, String> {
    let old_passphrase = Zeroizing::new(old_passphrase);
    let new_passphrase = Zeroizing::new(new_passphrase);
    {
        let mut svc = state.inner.lock().await;
        svc.change_passphrase(&old_passphrase, &new_passphrase)
            .map_err(|e| e.to_string())?;
    }

    // The core migration disables biometric unlock before it commits the new
    // vault. Removing the Android Keystore entry is defense in depth: even if
    // cleanup fails, the old passphrase is both disabled and cryptographically
    // unable to decrypt the migrated vault.
    let cleanup = clear_native_biometric_secret(&app).await;
    Ok(PassphraseChangeOutcome {
        biometric_unlock_disabled: true,
        native_biometric_secret_cleared: cleanup.is_ok(),
        warning: cleanup.err().map(|error| {
            format!(
                "passphrase changed and biometric unlock disabled, but Android Keystore cleanup failed: {error}"
            )
        }),
    })
}

#[tauri::command]
pub fn wallet_clear_tx_history(state: State<'_, AppState>) -> Result<(), String> {
    let mut svc = state.inner.blocking_lock();
    svc.clear_tx_history().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn wallet_list_bill_summaries(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let svc = state.inner.blocking_lock();
    let summaries = svc.list_bill_summaries().map_err(|e| e.to_string())?;
    serde_json::to_value(summaries).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn wallet_export_all_bills_json(state: State<'_, AppState>) -> Result<String, String> {
    let svc = state.inner.blocking_lock();
    svc.export_all_bills_json().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn wallet_get_bill_hex(
    payment_id: String,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let svc = state.inner.blocking_lock();
    svc.get_bill_hex(&payment_id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn wallet_export_bill_json(
    payment_id: String,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let svc = state.inner.blocking_lock();
    svc.export_bill_json(&payment_id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn wallet_update_privacy_settings(
    privacy: PrivacySettings,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let mut svc = state.inner.blocking_lock();
    svc.update_privacy_settings(privacy)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_preview_send(
    to: String,
    amount_mei: f64,
    send_options: Option<hacash_wallet_core::SendOptions>,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let mut svc = state.inner.lock().await;
    let options = send_options.unwrap_or_else(|| {
        hacash_wallet_core::SendOptions::from_preferences(&svc.get_settings().send)
    });
    let preview = svc
        .preview_send(&to, amount_mei, &options)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::to_value(preview).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_send_hac(
    to: String,
    amount_mei: f64,
    send_options: Option<hacash_wallet_core::SendOptions>,
    reviewed: Option<hacash_wallet_core::ReviewedSendExpectation>,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let mut svc = state.inner.lock().await;
    let options = send_options.unwrap_or_else(|| {
        hacash_wallet_core::SendOptions::from_preferences(&svc.get_settings().send)
    });
    let result = match reviewed {
        Some(reviewed) => {
            svc.send_hac_reviewed(&to, amount_mei, options, reviewed)
                .await
        }
        None => svc.send_hac(&to, amount_mei, options).await,
    }
    .map_err(|e| e.to_string())?;
    serde_json::to_value(result).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn wallet_platform_info() -> Result<serde_json::Value, String> {
    Ok(serde_json::json!({
        "platform": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "mobile": cfg!(any(target_os = "android", target_os = "ios")),
    }))
}

#[tauri::command]
pub async fn wallet_query_diamond(
    name: String,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let reader = {
        let svc = state
            .inner
            .try_lock()
            .map_err(|_| WALLET_BUSY_RETRY.to_string())?;
        svc.diamond_metadata_reader()
    };
    let info = reader.query(&name).await.map_err(|e| e.to_string())?;
    serde_json::to_value(info).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_list_owned_diamonds(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    let mut svc = state.inner.lock().await;
    svc.list_owned_diamonds().await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_preview_send_hacd(
    to: String,
    diamond_names: Vec<String>,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let mut svc = state.inner.lock().await;
    let preview = svc
        .preview_send_hacd(&to, &diamond_names)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::to_value(preview).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_preview_send_native_asset(
    to: String,
    serial: String,
    amount: String,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let mut svc = state.inner.lock().await;
    let preview = svc
        .preview_send_native_asset(&to, &serial, &amount)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::to_value(preview).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_query_native_asset_metadata(
    serial: String,
) -> Result<hacash_wallet_core::NativeAssetMetadata, String> {
    let serial =
        hacash_wallet_core::native_asset_send::parse_positive_u64_decimal(&serial, "Asset serial")
            .map_err(|error| error.to_string())?;
    hacash_wallet_core::fetch_native_asset_metadata(serial)
        .await
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn wallet_send_hacd(
    to: String,
    diamond_names: Vec<String>,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let mut svc = state.inner.lock().await;
    let result = svc
        .send_hacd(&to, &diamond_names)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::to_value(result).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_channel_info(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let mut svc = state.inner.lock().await;
    let info = svc.channel_info().await.map_err(|e| e.to_string())?;
    serde_json::to_value(info).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_preview_channel_open(
    hub_address: String,
    user_deposit_mei: String,
    hub_deposit_mei: String,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let mut svc = state.inner.lock().await;
    let preview = svc
        .preview_channel_open(&hub_address, &user_deposit_mei, &hub_deposit_mei)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::to_value(preview).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_open_channel(
    hub_address: String,
    user_deposit_mei: f64,
    hub_deposit_mei: f64,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let mut svc = state.inner.lock().await;
    svc.open_channel(&hub_address, user_deposit_mei, hub_deposit_mei)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_close_channel(state: State<'_, AppState>) -> Result<String, String> {
    let mut svc = state.inner.lock().await;
    svc.close_channel().await.map_err(|e| e.to_string())
}

#[tauri::command]
pub fn wallet_import_watch_only(
    address: String,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let mut svc = state.inner.blocking_lock();
    svc.import_watch_only(&address).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn wallet_open_watch_only(state: State<'_, AppState>) -> Result<String, String> {
    let mut svc = state.inner.blocking_lock();
    svc.open_watch_only().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn wallet_set_security_profile(
    profile: String,
    current_passphrase: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let current_passphrase = Zeroizing::new(current_passphrase);
    // Paranoid sets yubikey_required, so every send then demands a WebAuthn ceremony
    // that Android cannot perform: selecting it here stops every send on the device
    // until the profile is changed back. The mobile interface disables the control,
    // but a disabled button is a suggestion, not a policy. Cold Vault still reaches
    // the paranoid profile, because migrate_vault_encryption sets it directly and
    // never passes through this command.
    #[cfg(target_os = "android")]
    {
        if profile == "paranoid" {
            return Err(
                "Paranoid requires a WebAuthn ceremony for every send, which Android \
                 cannot complete. Enable it on the desktop wallet, or use Cold Vault for an \
                 offline mobile signer."
                    .into(),
            );
        }
    }
    let mut svc = state.inner.blocking_lock();
    let profile = match profile.as_str() {
        "paranoid" => SecurityProfile::paranoid(),
        _ => SecurityProfile::default(),
    };
    svc.change_security_profile(&current_passphrase, profile)
        .map_err(|e| e.to_string())
}

/// Choose the amount at or above which a signature needs a second factor.
///
/// Its own authenticated command, because `wallet_update_settings` refuses the change:
/// raising the amount widens the range of payments that need no confirmation, which is
/// the same class of decision as changing the security profile.
#[tauri::command]
pub fn wallet_set_second_factor_threshold(
    amount_mei: Option<u64>,
    current_passphrase: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let current_passphrase = Zeroizing::new(current_passphrase);
    let mut svc = state.inner.blocking_lock();
    svc.set_second_factor_threshold(&current_passphrase, amount_mei)
        .map_err(|e| e.to_string())
}

/// Give or withdraw consent to the capped, Hub-dependent mainnet Fast Pay pilot.
///
/// Its own authenticated command, because `wallet_update_settings` refuses to
/// turn it on: it chooses the settlement model every later mainnet payment and
/// channel open is judged under. Withdrawing consent also works through the
/// generic settings command, so a user is never locked into the pilot by a
/// screen that cannot ask for a passphrase.
#[tauri::command]
pub fn wallet_set_mainnet_fast_pay_consent(
    consented: bool,
    current_passphrase: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let current_passphrase = Zeroizing::new(current_passphrase);
    let mut svc = state.inner.blocking_lock();
    svc.set_trusted_mainnet_fast_pay_pilot(&current_passphrase, consented)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_set_hardware_mode(
    mode: String,
    current_passphrase: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let current_passphrase = Zeroizing::new(current_passphrase);
    let hw = match mode.as_str() {
        "software" => HardwareSigningMode::Software,
        "webauthn_gate" => HardwareSigningMode::WebAuthnGate,
        "airgap_only" => HardwareSigningMode::AirgapOnly,
        "watch_only" => HardwareSigningMode::WatchOnly,
        _ => return Err("unknown signing policy".into()),
    };

    // Cold Vault is irreversible, so a correct passphrase is not sufficient
    // authority. It has its own prepared, ceremony-bound command pair.
    if hw == HardwareSigningMode::AirgapOnly {
        return Err(
            "cold vault activation must use wallet_prepare_cold_vault_activation and \
             wallet_execute_prepared_cold_vault_activation"
                .into(),
        );
    }

    let mut svc = state.inner.lock().await;
    svc.change_hardware_signing_mode(&current_passphrase, hw)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_preview_send_btc(
    to: String,
    satoshi: u64,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let mut svc = state.inner.lock().await;
    let preview = svc
        .preview_send_btc(&to, satoshi)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::to_value(preview).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn wallet_send_btc(
    to: String,
    satoshi: u64,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let mut svc = state.inner.lock().await;
    let result = svc
        .send_btc(&to, satoshi)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::to_value(result).map_err(|e| e.to_string())
}
