use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

mod bundle;

pub(crate) fn refresh_recovery(svc: &mut hacash_wallet_core::WalletService, pass: &str) {
    if bundle::recovery_time().is_ok_and(|t| t.is_some())
        && bundle::recovery_action(svc, pass, "refresh").is_err()
    {
        tracing::warn!("The local recovery copy could not be refreshed. Check it in Security.");
    }
}

#[tauri::command]
pub async fn wallet_recovery_copy(
    action: String,
    passphrase: String,
    state: State<'_, AppState>,
) -> Result<Option<u64>, String> {
    let pass = Zeroizing::new(passphrase);
    if action == "refresh" {
        return Err("Use save to create a recovery copy".into());
    }
    let mut svc = state.inner.lock().await;
    bundle::recovery_action(&mut svc, &pass, &action).map_err(|e| e.to_string())
}

use crate::state::AppState;

#[tauri::command]
pub async fn wallet_export_backup(
    passphrase: String,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let passphrase = Zeroizing::new(passphrase);
    let mut svc = state.inner.lock().await;
    bundle::export_bundle(&mut svc, &passphrase).map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn wallet_export_backup_to_downloads(
    passphrase: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let passphrase = Zeroizing::new(passphrase);
    let json = Zeroizing::new({
        let mut svc = state.inner.lock().await;
        bundle::export_bundle(&mut svc, &passphrase).map_err(|error| error.to_string())?
    });
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let filename = format!("hacash-full-backup-v1-{stamp}.json");
    // Must be app_cache_dir, not cache_dir. On Android the two are different
    // directories: cache_dir resolves to getExternalCacheDir, which lives on shared
    // storage, while app_cache_dir resolves to getCacheDir, the app's private cache.
    // The native helper only accepts a source staged directly in activity.cacheDir,
    // so staging in the external cache made every Android export fail with a
    // misleading "Backup source missing" error. Private storage is also the right
    // place for a file that holds the encrypted key, however briefly.
    let cache_dir = app.path().app_cache_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&cache_dir).map_err(|e| e.to_string())?;
    let cache_path = cache_dir.join(&filename);
    if json.len() > bundle::MAX_BACKUP_ENVELOPE_BYTES {
        return Err("backup file exceeds the safe size limit".into());
    }
    hacash_wallet_core::paths::secure_write(&cache_path, json.as_bytes())
        .map_err(|error| format!("write encrypted backup cache: {error}"))?;
    let path = cache_path.to_string_lossy().into_owned();

    #[cfg(target_os = "android")]
    let result = crate::backup_android::copy_backup_file_to_downloads(&app, &path, &filename).await;
    #[cfg(not(target_os = "android"))]
    let result = {
        let _ = (&app, &path, &filename);
        Err("Downloads export is only supported on Android".into())
    };

    if let Err(error) = hacash_wallet_core::paths::secure_delete_backup_file(&cache_path) {
        tracing::warn!("temporary backup cache cleanup failed: {error}");
    }
    result
}

#[tauri::command]
pub fn wallet_preview_backup(json: String) -> Result<serde_json::Value, String> {
    let preview = bundle::preview(json.trim()).map_err(|error| error.to_string())?;
    serde_json::to_value(preview).map_err(|error| error.to_string())
}

pub fn recover_interrupted_restore() -> Result<(), String> {
    bundle::recover_interrupted_restore().map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn wallet_import_backup<R: tauri::Runtime>(
    json: String,
    passphrase: String,
    delete_source: Option<String>,
    allow_legacy: Option<bool>,
    app: tauri::AppHandle<R>,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let json = Zeroizing::new(json);
    let passphrase = Zeroizing::new(passphrase);
    // External backup deletion is deliberately user-controlled. An IPC caller must never gain
    // arbitrary .json/content-URI deletion authority merely by completing a restore.
    let _ = delete_source;
    let address = {
        let mut svc = state.inner.lock().await;
        bundle::restore(
            &mut svc,
            json.trim(),
            &passphrase,
            allow_legacy.unwrap_or(false),
        )
        .map_err(|error| error.to_string())?
    };
    // A restore replaces the address this machine's relay carries mail for.
    crate::commands::sync_relay_after_wallet_identity_change(&app).await?;
    Ok(address)
}
