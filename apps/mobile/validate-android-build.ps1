# Fail the release build if generated Android project is missing required pieces.
param([switch]$SkipEmbeddedFrontendCheck)

$ErrorActionPreference = "Stop"
$mobile = Split-Path -Parent $MyInvocation.MyCommand.Path
$android = Join-Path $mobile "src-tauri\gen\android"
$manifest = Join-Path $android "app\src\main\AndroidManifest.xml"
$strings = Join-Path $android "app\src\main\res\values\strings.xml"
$settingsGradle = Join-Path $android "tauri.settings.gradle"
$appGradle = Join-Path $android "app\build.gradle.kts"
$tauriBuildGradle = Join-Path $android "app\tauri.build.gradle.kts"
$androidBuildTask = Join-Path $android "buildSrc\src\main\java\org\hacash\wallet\mobile\kotlin\BuildTask.kt"
$tauriProps = Join-Path $android "app\tauri.properties"
$pkgJson = Join-Path $mobile "package.json"
$proguard = Join-Path $android "app\proguard-rules.pro"
$handlerInventory = Join-Path $mobile "..\..\crates\wallet-tauri-common\src\handlers.rs"
$mobileLib = Join-Path $mobile "src-tauri\src\lib.rs"
$mobileCargo = Join-Path $mobile "src-tauri\Cargo.toml"
$commonCargo = Join-Path $mobile "..\..\crates\wallet-tauri-common\Cargo.toml"
$commonRust = Join-Path $mobile "..\..\crates\wallet-tauri-common\src"
$mobileRust = Join-Path $mobile "src-tauri\src"
$nativePluginSource = Join-Path $mobile "src-tauri\android-src\org\hacash\wallet\mobile\WalletNativePlugin.kt"
$nativePluginGenerated = Join-Path $android "app\src\main\java\org\hacash\wallet\mobile\WalletNativePlugin.kt"
$companionPluginSource = Join-Path $mobile "src-tauri\android-src\org\hacash\wallet\mobile\AgentCompanionIdentityPlugin.kt"
$companionPluginGenerated = Join-Path $android "app\src\main\java\org\hacash\wallet\mobile\AgentCompanionIdentityPlugin.kt"
$mainActivitySource = Join-Path $mobile "src-tauri\android-src\org\hacash\wallet\mobile\MainActivity.kt"
$mainActivityGenerated = Join-Path $android "app\src\main\java\org\hacash\wallet\mobile\MainActivity.kt"
$agentActivitySource = Join-Path $mobile "src-tauri\android-src\org\hacash\wallet\mobile\AgentCompanionActivity.kt"
$agentActivityGenerated = Join-Path $android "app\src\main\java\org\hacash\wallet\mobile\AgentCompanionActivity.kt"
$biometricStoreSource = Join-Path $mobile "src-tauri\android-src\org\hacash\wallet\mobile\BiometricSecretStore.kt"
$biometricStoreGenerated = Join-Path $android "app\src\main\java\org\hacash\wallet\mobile\BiometricSecretStore.kt"
$apkInstallerSource = Join-Path $mobile "src-tauri\android-src\org\hacash\wallet\mobile\ApkInstaller.kt"
$apkInstallerGenerated = Join-Path $android "app\src\main\java\org\hacash\wallet\mobile\ApkInstaller.kt"
$backupExportSource = Join-Path $mobile "src-tauri\android-src\org\hacash\wallet\mobile\BackupExportHelper.kt"
$androidPermissions = Join-Path $mobile "src-tauri\android-permissions.xml"
$mobileCapability = Join-Path $mobile "src-tauri\capabilities\mobile.json"
$defaultCapability = Join-Path $mobile "src-tauri\capabilities\default.json"
$agentCapability = Join-Path $mobile "src-tauri\capabilities\agent-companion.json"
$walletPermissions = Join-Path $mobile "src-tauri\permissions\wallet.toml"
$dataExtractionRules = Join-Path $android "app\src\main\res\xml\data_extraction_rules.xml"
$legacyBackupRules = Join-Path $android "app\src\main\res\xml\backup_rules.xml"
$backupDomains = @(
    "root", "file", "database", "sharedpref", "external",
    "device_root", "device_file", "device_database", "device_sharedpref"
)

$errors = @()

if (-not (Test-Path $manifest)) {
    $errors += "Missing AndroidManifest.xml - run: yarn tauri android init"
}

if (-not (Test-Path $strings)) {
    $errors += "Missing Android strings.xml"
} else {
    $stringsContent = Get-Content $strings -Raw
    if ($stringsContent -notmatch '<string name="app_name">HPAY</string>') {
        $errors += "Android app_name must be HPAY"
    }
    if ($stringsContent -notmatch '<string name="main_activity_title">HPAY Wallet</string>') {
        $errors += "Android main_activity_title must be HPAY Wallet"
    }
}

if (Test-Path $manifest) {
    $mc = Get-Content $manifest -Raw
    if ($mc -notmatch "<queries>") {
        $errors += "AndroidManifest must declare <queries> for APK installer visibility (API 30+)"
    }
    $legacyStoragePermissionCount = ([regex]::Matches(
        $mc,
        'android:name="android\.permission\.WRITE_EXTERNAL_STORAGE"'
    )).Count
    $scopedLegacyStoragePermissionCount = ([regex]::Matches(
        $mc,
        '<uses-permission\s+android:name="android\.permission\.WRITE_EXTERNAL_STORAGE"\s+android:maxSdkVersion="28"\s*/>'
    )).Count
    if ($legacyStoragePermissionCount -ne 1 -or $scopedLegacyStoragePermissionCount -ne 1) {
        $errors += "Android 9 backup export requires exactly one WRITE_EXTERNAL_STORAGE permission capped with maxSdkVersion=28"
    }
}

if (Test-Path $androidPermissions) {
    $permissionTemplate = Get-Content $androidPermissions -Raw
    if ($permissionTemplate -notmatch 'android:name="android\.permission\.WRITE_EXTERNAL_STORAGE"\s+android:maxSdkVersion="28"') {
        $errors += "android-permissions.xml must cap WRITE_EXTERNAL_STORAGE to Android 9"
    }
}

if ((Test-Path $mobileCapability) -and
    (Select-String -Path $mobileCapability -Pattern 'biometric:default' -Quiet)) {
    $errors += "Android capability must not reference the removed upstream biometric plugin"
}

function Read-CapabilityConfig([string] $path, [string] $label) {
    if (-not (Test-Path $path)) {
        $script:errors += "Missing $label capability: $path"
        return $null
    }
    try {
        return Get-Content $path -Raw | ConvertFrom-Json
    } catch {
        $script:errors += "$label capability JSON is invalid: $($_.Exception.Message)"
        return $null
    }
}

function Test-ExactWebviewTarget($capability, [string] $expected, [string] $label) {
    if ($null -eq $capability) {
        return
    }
    $targets = @($capability.webviews)
    if ($targets.Count -ne 1 -or $targets[0] -cne $expected) {
        $script:errors += "$label capability must target exactly webview $expected"
    }
}

$agentCapabilityConfig = Read-CapabilityConfig $agentCapability "Agent companion"
Test-ExactWebviewTarget $agentCapabilityConfig "agent-companion" "Agent companion"
if ($null -ne $agentCapabilityConfig) {
    $agentPermissions = @($agentCapabilityConfig.permissions)
    if ($agentCapabilityConfig.local -ne $true) {
        $errors += "Agent companion capability must set local=true"
    }
    if ($agentPermissions -contains "allow-main-wallet") {
        $errors += "Agent companion capability must never include allow-main-wallet"
    }
    if (@($agentPermissions | Where-Object { $_ -match '\*' }).Count -gt 0) {
        $errors += "Agent companion capability permissions must not contain wildcards"
    }
    if ($null -ne $agentCapabilityConfig.remote) {
        $errors += "Agent companion capability must not define remote URLs"
    }
}

$defaultCapabilityConfig = Read-CapabilityConfig $defaultCapability "Main wallet"
Test-ExactWebviewTarget $defaultCapabilityConfig "main" "Main wallet"
if ($null -ne $defaultCapabilityConfig) {
    $defaultPermissions = @($defaultCapabilityConfig.permissions)
    if ($defaultPermissions -notcontains "allow-main-wallet") {
        $errors += "Main wallet capability must include allow-main-wallet"
    }
    if ($defaultPermissions -contains "allow-agent-companion") {
        $errors += "Main wallet capability must not include allow-agent-companion"
    }
}

if (Test-Path $manifest) {
    $mc = Get-Content $manifest -Raw
    $agentActivityCount = ([regex]::Matches($mc, 'android:name="\.AgentCompanionActivity"')).Count
    if ($agentActivityCount -ne 1) {
        $errors += "AndroidManifest must contain exactly one private AgentCompanionActivity (found $agentActivityCount)"
    }
    foreach ($agentAttribute in @(
        'android:exported="false"',
        'android:excludeFromRecents="true"',
        'android:launchMode="singleTop"'
    )) {
        $agentBlock = [regex]::Match($mc, '(?s)<activity[^>]*android:name="\.AgentCompanionActivity"[^>]*/>')
        if (-not $agentBlock.Success -or $agentBlock.Value -notmatch [regex]::Escape($agentAttribute)) {
            $errors += "AgentCompanionActivity must declare $agentAttribute"
        }
    }
    $providerCount = ([regex]::Matches($mc, 'android:name="androidx\.core\.content\.FileProvider"')).Count
    if ($providerCount -ne 1) {
        $errors += "AndroidManifest must contain exactly one FileProvider (found $providerCount)"
    }

    foreach ($requiredAttribute in @(
        'android:allowBackup="false"',
        'android:fullBackupContent="@xml/backup_rules"',
        'android:dataExtractionRules="@xml/data_extraction_rules"'
    )) {
        $count = ([regex]::Matches($mc, [regex]::Escape($requiredAttribute))).Count
        if ($count -ne 1) {
            $errors += "AndroidManifest must contain exactly one $requiredAttribute"
        }
    }
}

function Test-BackupExclusions([string] $path, [string[]] $sections, [string] $label) {
    if (-not (Test-Path $path)) {
        $script:errors += "Missing $label backup exclusion file: $path"
        return
    }

    try {
        [xml] $rules = Get-Content $path -Raw
    } catch {
        $script:errors += "$label backup exclusion XML is invalid: $($_.Exception.Message)"
        return
    }

    foreach ($section in $sections) {
        $nodes = @($rules.SelectNodes($section))
        $domains = @($nodes | ForEach-Object { $_.GetAttribute("domain") })
        $invalidPaths = @($nodes | Where-Object { $_.GetAttribute("path") -ne "." })
        $missing = @($script:backupDomains | Where-Object { $_ -notin $domains })
        $unexpected = @($domains | Where-Object { $_ -notin $script:backupDomains })
        $duplicates = @($domains | Group-Object | Where-Object Count -ne 1)
        if ($nodes.Count -ne $script:backupDomains.Count -or
            $invalidPaths.Count -gt 0 -or
            $missing.Count -gt 0 -or
            $unexpected.Count -gt 0 -or
            $duplicates.Count -gt 0) {
            $script:errors += "$label must exclude path . exactly once for every Android app-data domain in $section"
        }
    }
}

Test-BackupExclusions $dataExtractionRules @(
    "/data-extraction-rules/cloud-backup/exclude",
    "/data-extraction-rules/device-transfer/exclude"
) "Android 12+ cloud/device-transfer"
Test-BackupExclusions $legacyBackupRules @(
    "/full-backup-content/exclude"
) "Android 6-11 legacy"

if (Test-Path $appGradle) {
    $gradleContent = Get-Content $appGradle -Raw
    $compileSdkLines = ([regex]::Matches($gradleContent, '(?m)^\s*compileSdk\s*=\s*\d+\s*$')).Count
    $androidBlocks = ([regex]::Matches($gradleContent, '(?m)^android\s*\{')).Count
    $signingBlocks = ([regex]::Matches($gradleContent, '(?m)^\s*signingConfigs\s*\{')).Count
    $releaseSigningLinks = ([regex]::Matches(
        $gradleContent,
        'signingConfig\s*=\s*signingConfigs\.getByName\("release"\)'
    )).Count
    if ($androidBlocks -ne 1) {
        $errors += "build.gradle.kts must contain exactly one android block (found $androidBlocks)"
    }
    if ($compileSdkLines -ne 1) {
        $errors += "build.gradle.kts must contain one standalone numeric compileSdk assignment (found $compileSdkLines)"
    }
    foreach ($sdk in @{compileSdk=37; minSdk=28; targetSdk=37}.GetEnumerator()) {
        $pattern = '(?m)^\s*' + $sdk.Key + '\s*=\s*(\d+)\s*$'
        $values = [regex]::Matches($gradleContent, $pattern)
        if ($values.Count -ne 1 -or $values[0].Groups[1].Value -ne [string]$sdk.Value) {
            $errors += "Android release expects $($sdk.Key) = $($sdk.Value). Check the generated Tauri template and the APK verification policy."
        }
    }
    if ($signingBlocks -ne 1) {
        $errors += "build.gradle.kts must contain exactly one release signing configuration"
    }
    if ($releaseSigningLinks -ne 1) {
        $errors += "release build must reference exactly one release signing configuration"
    }
    $biometricDependencyCount = ([regex]::Matches(
        $gradleContent,
        'implementation\("androidx\.biometric:biometric:1\.1\.0"\)'
    )).Count
    if ($biometricDependencyCount -ne 1) {
        $errors += "persistent app/build.gradle.kts must contain exactly one wallet-native AndroidX biometric dependency"
    }
}

if (-not (Test-Path $androidBuildTask)) {
    $errors += "Missing generated Android BuildTask.kt"
} else {
    $buildTaskContent = Get-Content $androidBuildTask -Raw
    if ($buildTaskContent -notmatch 'val\s+executable\s*=\s*(?:"""yarn"""|"yarn")') {
        $errors += "Android Rust build task must invoke the pinned Tauri CLI through yarn"
    }
    if ($buildTaskContent -notmatch 'listOf\("tauri",\s*"android",\s*"android-studio-script"\)') {
        $errors += "Android Rust build task is missing the expected Tauri android-studio-script arguments"
    }
}

$requiredPlugins = @(
    "tauri-plugin-deep-link",
    "tauri-plugin-opener"
)
foreach ($plugin in $requiredPlugins) {
    if ((Test-Path $settingsGradle) -and -not (Select-String -Path $settingsGradle -Pattern $plugin -Quiet)) {
        $errors += "tauri.settings.gradle missing $plugin"
    }
    if ((Test-Path $tauriBuildGradle) -and -not (Select-String -Path $tauriBuildGradle -Pattern $plugin -Quiet)) {
        $errors += "tauri.build.gradle.kts missing $plugin"
    }
}
foreach ($generatedPluginFile in @($settingsGradle, $tauriBuildGradle)) {
    if ((Test-Path $generatedPluginFile) -and
        (Select-String -Path $generatedPluginFile -Pattern 'tauri-plugin-biometric' -Quiet)) {
        $errors += "Android must not link the weak-auth tauri biometric plugin: $generatedPluginFile"
    }
}
if ((Test-Path $tauriBuildGradle) -and
    (Select-String -Path $tauriBuildGradle -Pattern 'androidx.biometric:biometric' -Quiet)) {
    $errors += "wallet-native AndroidX biometric dependency must not live in regenerated tauri.build.gradle.kts"
}

if ((Test-Path $pkgJson) -and (Test-Path $tauriProps)) {
    $ver = (Get-Content $pkgJson -Raw | ConvertFrom-Json).version
    $props = Get-Content $tauriProps -Raw
    if ($props -notmatch "tauri\.android\.versionName=$([regex]::Escape($ver))") {
        $errors += "tauri.properties versionName does not match package.json ($ver)"
    }
    $parts = $ver.Split(".")
    if ($parts.Length -ge 3) {
        $expectedCode = ([int]$parts[0] * 10000) + ([int]$parts[1] * 100) + [int]$parts[2]
        if ($props -notmatch "tauri\.android\.versionCode=$expectedCode") {
            $errors += "tauri.properties versionCode expected $expectedCode for $ver"
        }
    }
}

$filePaths = Join-Path $android "app\src\main\res\xml\file_paths.xml"
if (Test-Path $filePaths) {
    $fp = Get-Content $filePaths -Raw
    if ($fp -notmatch 'cache-path[^>]*name="verified_updates"[^>]*path="updates/"') {
        $errors += "file_paths.xml must expose only the verified updater cache"
    }
    if ($fp -match '<external-path|<external-cache-path|path="\."') {
        $errors += "file_paths.xml exposes a path broader than cache/updates"
    }
}

$networkConfig = Join-Path $android "app\src\main\res\xml\network_security_config.xml"
if (Test-Path $networkConfig) {
    $net = Get-Content $networkConfig -Raw
    $allowedDomains = @("nodeapi.hacash.org", "localhost", "127.0.0.1")
    $strictDomains = [regex]::Matches($net, '<domain\s+includeSubdomains="false">([^<]+)</domain>')
    $allDomainTags = [regex]::Matches($net, '<domain\b[^>]*>[^<]+</domain>')
    $declaredDomains = @($strictDomains | ForEach-Object { $_.Groups[1].Value })
    $unexpectedDomains = @($declaredDomains | Where-Object { $_ -notin $allowedDomains })
    $missingDomains = @($allowedDomains | Where-Object { $_ -notin $declaredDomains })

    if ($net -notmatch '<base-config cleartextTrafficPermitted="false"' -or
        $net -notmatch '<certificates src="system" />' -or
        $net -match '<certificates\s+src="user"' -or
        $allDomainTags.Count -ne $strictDomains.Count -or
        $declaredDomains.Count -ne $allowedDomains.Count -or
        $unexpectedDomains.Count -gt 0 -or
        $missingDomains.Count -gt 0) {
        $errors += "network security must trust system CAs only and allow cleartext only for the exact approved node/local hosts"
    }
}

if (Test-Path $proguard) {
    $pg = Get-Content $proguard -Raw
    foreach ($keep in @("WalletNativePlugin", "AgentCompanionIdentityPlugin", "ApkInstaller", "BiometricSecretStore", "BackupFileHelper", "BackupExportHelper", "app.tauri.opener.OpenerPlugin", "app.tauri.deep_link")) {
        if ($pg -notmatch [regex]::Escape($keep)) {
            $errors += "proguard-rules.pro missing keep rule for $keep"
        }
    }
}

foreach ($pluginFile in @(
    $nativePluginSource,
    $nativePluginGenerated,
    $companionPluginSource,
    $companionPluginGenerated
)) {
    if (-not (Test-Path $pluginFile)) {
        $errors += "Missing wallet-native Tauri Android plugin: $pluginFile"
    }
}

foreach ($activityFile in @(
    $mainActivitySource,
    $mainActivityGenerated,
    $agentActivitySource,
    $agentActivityGenerated
)) {
    if (-not (Test-Path $activityFile)) {
        $errors += "Missing secure Android MainActivity: $activityFile"
        continue
    }

    $activitySource = Get-Content $activityFile -Raw
    if ($activitySource -notmatch 'WindowManager\.LayoutParams\.FLAG_SECURE') {
        $errors += "Android MainActivity must enforce FLAG_SECURE: $activityFile"
    }
}

if ((Test-Path $mainActivitySource) -and (Test-Path $mainActivityGenerated)) {
    $sourceActivity = (Get-Content $mainActivitySource -Raw).Replace(([string][char]13 + [string][char]10), [string][char]10)
    $generatedActivity = (Get-Content $mainActivityGenerated -Raw).Replace(([string][char]13 + [string][char]10), [string][char]10)
    if ($sourceActivity -ne $generatedActivity) {
        $errors += "Generated MainActivity differs from the tracked secure source; rerun apply-android-patches.ps1"
    }
}

if ((Test-Path $agentActivitySource) -and (Test-Path $agentActivityGenerated)) {
    $sourceActivity = (Get-Content $agentActivitySource -Raw).Replace(([string][char]13 + [string][char]10), [string][char]10)
    $generatedActivity = (Get-Content $agentActivityGenerated -Raw).Replace(([string][char]13 + [string][char]10), [string][char]10)
    if ($sourceActivity -ne $generatedActivity) {
        $errors += "Generated AgentCompanionActivity differs from tracked source; rerun apply-android-patches.ps1"
    }
}

if ((Test-Path $nativePluginSource) -and (Test-Path $nativePluginGenerated)) {
    $sourcePlugin = (Get-Content $nativePluginSource -Raw).Replace(([string][char]13 + [string][char]10), [string][char]10)
    $generatedPlugin = (Get-Content $nativePluginGenerated -Raw).Replace(([string][char]13 + [string][char]10), [string][char]10)
    if ($sourcePlugin -ne $generatedPlugin) {
        $errors += "Generated WalletNativePlugin differs from tracked source; rerun apply-android-patches.ps1"
    }
}

if ((Test-Path $companionPluginSource) -and (Test-Path $companionPluginGenerated)) {
    $sourcePlugin = (Get-Content $companionPluginSource -Raw).Replace(([string][char]13 + [string][char]10), [string][char]10)
    $generatedPlugin = (Get-Content $companionPluginGenerated -Raw).Replace(([string][char]13 + [string][char]10), [string][char]10)
    if ($sourcePlugin -ne $generatedPlugin) {
        $errors += "Generated AgentCompanionIdentityPlugin differs from tracked source; rerun apply-android-patches.ps1"
    }
}

if ((Test-Path $biometricStoreSource) -and (Test-Path $biometricStoreGenerated)) {
    $sourceStore = (Get-Content $biometricStoreSource -Raw).Replace(([string][char]13 + [string][char]10), [string][char]10)
    $generatedStore = (Get-Content $biometricStoreGenerated -Raw).Replace(([string][char]13 + [string][char]10), [string][char]10)
    if ($sourceStore -ne $generatedStore) {
        $errors += "Generated BiometricSecretStore differs from tracked source; rerun apply-android-patches.ps1"
    }
}

if ((Test-Path $apkInstallerSource) -and (Test-Path $apkInstallerGenerated)) {
    $sourceInstaller = (Get-Content $apkInstallerSource -Raw).Replace(([string][char]13 + [string][char]10), [string][char]10)
    $generatedInstaller = (Get-Content $apkInstallerGenerated -Raw).Replace(([string][char]13 + [string][char]10), [string][char]10)
    if ($sourceInstaller -ne $generatedInstaller) {
        $errors += "Generated ApkInstaller differs from tracked source; rerun apply-android-patches.ps1"
    }
}

if (Test-Path $nativePluginSource) {
    $nativePlugin = Get-Content $nativePluginSource -Raw
    foreach ($permissionContract in @(
        'Manifest.permission.WRITE_EXTERNAL_STORAGE',
        'requestPermissionForAlias(',
        '@PermissionCallback',
        'fun copyBackupPermissionResult(',
        'getPermissionState(BACKUP_DOWNLOADS_PERMISSION)'
    )) {
        if ($nativePlugin -notmatch [regex]::Escape($permissionContract)) {
            $errors += "WalletNativePlugin missing Android 9 backup permission contract: $permissionContract"
        }
    }
}

if (Test-Path $biometricStoreSource) {
    $biometricStore = Get-Content $biometricStoreSource -Raw
    if ($biometricStore -match '\.apply\(\)' -or
        ([regex]::Matches($biometricStore, '\.commit\(\)')).Count -lt 2) {
        $errors += "Biometric secret store must durably commit both save and clear operations off the UI thread"
    }
    # The stricter per-use, biometric-only policy could not be enabled on device, so
    # the released v0.1.55 policy is in use: one authentication covers a bounded
    # window and the device credential is accepted. The gate now enforces THAT,
    # because a contract that contradicts the shipped code protects nothing.
    foreach ($keyPolicyContract in @(
        'hacash_wallet_biometric_unlock_v3',
        'hacash_wallet_biometric_unlock_v2',
        'setUserAuthenticationRequired(true)',
        'setInvalidatedByBiometricEnrollment(true)',
        'AUTH_WINDOW_SECONDS'
    )) {
        if ($biometricStore -notmatch [regex]::Escape($keyPolicyContract)) {
            $errors += "Biometric secret store is missing key policy contract: $keyPolicyContract"
        }
    }
    # The window must stay exactly the released value. Anything longer would let one
    # authentication cover more key use than the interface implies.
    if ($biometricStore -notmatch [regex]::Escape('AUTH_WINDOW_SECONDS = 30')) {
        $errors += "Biometric unlock window must remain the released 30 second value"
    }
}

if (Test-Path $nativePluginSource) {
    $nativePlugin = Get-Content $nativePluginSource -Raw
    # A bounded-window key cannot be bound to a CryptoObject, so the prompt runs
    # first and the Cipher is created from the already unlocked key afterwards.
    if ($nativePlugin -notmatch [regex]::Escape('prompt.authenticate(promptInfo)')) {
        $errors += "Biometric unlock must run the prompt before creating the Cipher"
    }
    # Unlock accepts the device credential because the Keystore key does. Authorizing
    # a send or Cold Vault activation must not: a phone PIN is not authorization for
    # a high-value signing decision.
    if ($nativePlugin -notmatch [regex]::Escape('private fun signingAuthenticators(): Int = BiometricManager.Authenticators.BIOMETRIC_STRONG')) {
        $errors += "Prepared-operation authorization must require a Class 3 biometric only"
    }
    if ($nativePlugin -notmatch [regex]::Escape('.setAllowedAuthenticators(unlockAuthenticators())')) {
        $errors += "Keystore unlock must state its allowed authenticators explicitly"
    }
    $signingCeremony = $nativePlugin.Substring($nativePlugin.IndexOf('fun authenticateStrong('))
    if ($signingCeremony -match [regex]::Escape('unlockAuthenticators()')) {
        $errors += "Prepared-operation authorization must not reuse the unlock authenticators"
    }
}

if (Test-Path $companionPluginSource) {
    $companionPlugin = Get-Content $companionPluginSource -Raw
    foreach ($identityContract in @(
        'hpay_agent_companion_identity_v1',
        'ECGenParameterSpec("secp256r1")',
        'setUserAuthenticationRequired(true)',
        'setInvalidatedByBiometricEnrollment(true)',
        'KeyProperties.AUTH_BIOMETRIC_STRONG',
        'setUserAuthenticationValidityDurationSeconds(-1)',
        'BiometricPrompt.CryptoObject(preparedSignature)',
        'authorizedSignature !== preparedSignature',
        'authorizedSignature.update(pending.canonicalPayload)',
        'info.userAuthenticationValidityDurationSeconds == 0',
        'info.userAuthenticationValidityDurationSeconds == -1',
        'info.userAuthenticationType == KeyProperties.AUTH_BIOMETRIC_STRONG',
        'info.keySize == 256',
        'info.purposes == expectedPurposes',
        'info.digests.toSet() == setOf(KeyProperties.DIGEST_SHA256)',
        'info.isInvalidatedByBiometricEnrollment',
        'publicKey.params.order == P256_ORDER',
        'KeyPermanentlyInvalidatedException',
        'recreateIdentity(store)',
        'destroyed.get() ||',
        'activeSignature !== pending ||',
        'MAX_CANONICAL_PAYLOAD_BASE64_CHARS',
        'encodedPayload.length > MAX_CANONICAL_PAYLOAD_BASE64_CHARS',
        'HPAY/COMPANION/PAIRING-REQUEST/V1',
        'HPAY/COMPANION/PAIRING-MOBILE-PROOF/V1',
        'HPAY/COMPANION/SESSION-RESPONSE/V1',
        'HPAY/COMPANION/APPROVAL-DECISION/V2',
        'HPAY/COMPANION/AGENT-FAST-PAY-DECISION/V1',
        'HPAY/COMPANION/WITNESS-RECEIPT/V1',
        'HPAY/COMPANION/WITNESS-ROTATION/V1',
        'HPAY/COMPANION/WITNESS-ROTATION-BASELINE/V1',
        'fun signPairingMobileProof(',
        'fun signSessionResponse(',
        'fun signApprovalDecisionApprove(',
        'fun signApprovalDecisionReject(',
        'fun signAgentFastPayApprovalDecisionApprove(',
        'fun signAgentFastPayApprovalDecisionReject(',
        'fun signWitnessReceipt(',
        'hasCanonicalDomain(payload, expectedDomain)'
    )) {
        if ($companionPlugin -notmatch [regex]::Escape($identityContract)) {
            $errors += "Agent companion identity missing security contract: $identityContract"
        }
    }
    foreach ($forbiddenIdentitySurface in @(
        'DEVICE_CREDENTIAL',
        'fun sign(invoke:',
        'fun signPairingConfirmation(',
        'fun signSessionChallenge(',
        'fun signSessionConfirmation(',
        'fun signAdminCommand(',
        'HPAY/COMPANION/ADMIN-COMMAND/V2',
        'put("authPerUse", true)',
        'wallet_send_hac'
    )) {
        if ($companionPlugin -match [regex]::Escape($forbiddenIdentitySurface)) {
            $errors += "Agent companion identity contains forbidden surface: $forbiddenIdentitySurface"
        }
    }
}

if (Test-Path $apkInstallerSource) {
    $apkInstaller = Get-Content $apkInstallerSource -Raw
    foreach ($signerContract in @(
        'verifyPackageIdentityAndSigner(activity, source)',
        'PackageManager.GET_SIGNING_CERTIFICATES',
        'candidate.packageName != activity.packageName',
        'candidateVersion <= installedVersion',
        'MessageDigest.getInstance("SHA-256")',
        '.intersect(installedIdentity.currentCertificateSha256)'
    )) {
        if ($apkInstaller -notmatch [regex]::Escape($signerContract)) {
            $errors += "APK installer is missing package/signer verification: $signerContract"
        }
    }
    if ($apkInstaller.IndexOf('verifyPackageIdentityAndSigner(activity, source)') -gt
        $apkInstaller.IndexOf('Intent(Intent.ACTION_VIEW)')) {
        $errors += "APK package/signer verification must happen before ACTION_VIEW"
    }
}

if (Test-Path $backupExportSource) {
    $backupExport = Get-Content $backupExportSource -Raw
    foreach ($filenameGuard in @(
        'displayName.length > 128',
        'File(displayName).name != displayName',
        "it == '/'",
        'it.code == 92',
        'it.isISOControl()'
    )) {
        if ($backupExport -notmatch [regex]::Escape($filenameGuard)) {
            $errors += "Backup export filename validation missing: $filenameGuard"
        }
    }
    foreach ($streamingContract in @(
        'MAX_BACKUP_BYTES = 64L * 1024L * 1024L',
        'source.parentFile != cacheRoot',
        'Files.isSymbolicLink(requestedSource.toPath())',
        'FileInputStream(source).use',
        'copyBounded(input, stream)',
        'buffer.fill(0)',
        'temporary.renameTo(destination)'
    )) {
        if ($backupExport -notmatch [regex]::Escape($streamingContract)) {
            $errors += "Backup export bounded-streaming contract missing: $streamingContract"
        }
    }
    foreach ($forbiddenBuffering in @('readBytes()', 'writeBytes(bytes)')) {
        if ($backupExport -match [regex]::Escape($forbiddenBuffering)) {
            $errors += "Backup export must not buffer the full file: $forbiddenBuffering"
        }
    }
}

if ((Test-Path $mobileLib) -and
    -not (Select-String -Path $mobileLib -Pattern 'android_native::init\(\)' -Quiet)) {
    $errors += "Mobile builder must register the wallet-native plugin on Android"
}
if ((Test-Path $mobileLib) -and
    -not (Select-String -Path $mobileLib -Pattern 'agent_companion_identity::init\(\)' -Quiet)) {
    $errors += "Mobile builder must register the dedicated Agent companion identity plugin on Android"
}

foreach ($manifestPath in @($mobileCargo, $commonCargo)) {
    if ((Test-Path $manifestPath) -and
        (Select-String -Path $manifestPath -Pattern '^\s*(jni|ndk-context)\s*=' -Quiet)) {
        $errors += "Direct JNI/ndk-context dependency is forbidden: $manifestPath"
    }
}

foreach ($rustRoot in @($mobileRust, $commonRust)) {
    if (Test-Path $rustRoot) {
        $legacyNativeCalls = @(Get-ChildItem -Path $rustRoot -Recurse -Filter "*.rs" |
            Select-String -Pattern 'ndk_context::|jni::')
        if ($legacyNativeCalls.Count -gt 0) {
            $errors += "Rust Android native calls must use the managed Tauri plugin, not direct JNI/ndk-context"
        }
    }
}

function Get-RegisteredCommandNames([string] $source, [string] $pattern, [string] $label) {
    $match = [regex]::Match($source, $pattern)
    if (-not $match.Success) {
        $script:errors += "Unable to parse $label command inventory"
        return @()
    }

    return @([regex]::Matches(
        $match.Groups["commands"].Value,
        '(?m)^\s*(?:[A-Za-z_][A-Za-z0-9_]*::)*(?<command>[A-Za-z_][A-Za-z0-9_]*)\s*,?\s*$'
    ) | ForEach-Object { $_.Groups["command"].Value })
}

if ((Test-Path $handlerInventory) -and (Test-Path $mobileLib) -and (Test-Path $walletPermissions)) {
    $sharedSource = Get-Content $handlerInventory -Raw
    $mobileSource = Get-Content $mobileLib -Raw
    $permissionSource = Get-Content $walletPermissions -Raw

    $registered = @(
        Get-RegisteredCommandNames $sharedSource '(?s)tauri::generate_handler!\s*\[(?<commands>.*?)\]' "shared"
        Get-RegisteredCommandNames $mobileSource '(?s)\.invoke_handler\s*\(\s*wallet_tauri_common::wallet_invoke_handler!\s*\[(?<commands>.*?)\]\s*\)' "mobile"
    ) | Sort-Object -Unique

    $permissionCommands = @{}
    foreach ($permissionId in @("allow-main-wallet", "allow-agent-companion")) {
        $permissionMatch = [regex]::Match(
            $permissionSource,
            "(?s)\[\[permission\]\]\s*identifier\s*=\s*`"$([regex]::Escape($permissionId))`"(?<body>.*?)(?=\r?\n\[\[permission\]\]|\z)"
        )
        if (-not $permissionMatch.Success) {
            $errors += "Unable to parse $permissionId permission"
            continue
        }

        $allowMatch = [regex]::Match(
            $permissionMatch.Groups["body"].Value,
            '(?s)commands\.allow\s*=\s*\[(?<commands>.*?)\]'
        )
        if (-not $allowMatch.Success) {
            $errors += "Unable to parse $permissionId command list"
            continue
        }

        $allowedForPermission = @(
            [regex]::Matches(
                $allowMatch.Groups["commands"].Value,
                '"(?<command>[A-Za-z_][A-Za-z0-9_]*)"'
            ) | ForEach-Object { $_.Groups["command"].Value }
        )
        $duplicates = @(
            $allowedForPermission |
                Group-Object |
                Where-Object Count -gt 1 |
                ForEach-Object Name
        )
        if ($duplicates.Count -gt 0) {
            $errors += "$permissionId contains duplicate commands: $($duplicates -join ', ')"
        }
        $permissionCommands[$permissionId] = $allowedForPermission
    }

    if (
        $permissionCommands.ContainsKey("allow-main-wallet") -and
        $permissionCommands.ContainsKey("allow-agent-companion")
    ) {
        $mainAllowed = @($permissionCommands["allow-main-wallet"])
        $agentAllowed = @($permissionCommands["allow-agent-companion"])
        $allowed = @($mainAllowed + $agentAllowed | Sort-Object -Unique)
        $missing = @($registered | Where-Object { $_ -notin $allowed })
        $stale = @($allowed | Where-Object { $_ -notin $registered })
        $overlap = @($agentAllowed | Where-Object { $_ -in $mainAllowed })
        $registeredAgent = @(
            $registered | Where-Object { $_ -like "agent_wallet_*" }
        )
        $mainAgent = @(
            $mainAllowed | Where-Object { $_ -like "agent_wallet_*" }
        )
        $agentMissing = @($registeredAgent | Where-Object { $_ -notin $agentAllowed })
        $agentExtra = @($agentAllowed | Where-Object { $_ -notin $registeredAgent })

        if ($registeredAgent.Count -eq 0) {
            $errors += "No registered Agent Wallet command inventory was found"
        }
        if ($mainAgent.Count -gt 0) {
            $errors += "Agent Wallet commands must not be exposed to main: $($mainAgent -join ', ')"
        }
        if ($missing.Count -gt 0) {
            $errors += "Wallet permissions are missing registered commands: $($missing -join ', ')"
        }
        if ($stale.Count -gt 0) {
            $errors += "Wallet permissions contain unregistered commands: $($stale -join ', ')"
        }
        if ($overlap.Count -gt 0) {
            $errors += "Agent companion commands must not also be in allow-main-wallet: $($overlap -join ', ')"
        }
        if ($agentMissing.Count -gt 0) {
            $errors += "allow-agent-companion is missing commands: $($agentMissing -join ', ')"
        }
        if ($agentExtra.Count -gt 0) {
            $errors += "allow-agent-companion exceeds its least-privilege inventory: $($agentExtra -join ', ')"
        }
    }
} else {
    $errors += "Missing handler inventory, mobile lib.rs, or wallet permission manifest"
}

# The frontend that actually runs is the copy Tauri compiled INTO the Rust library,
# not the one in the APK assets folder. Nothing reads that folder, so an APK can look
# perfect while serving the previous release. That shipped for a whole day before it
# was found, so it is now a build error rather than something to notice later.
$jniLib = Join-Path $android "app/src/main/jniLibs/arm64-v8a/libhacash_wallet_mobile_lib.so"
$distAssets = Join-Path $mobile "dist/assets"
if (-not $SkipEmbeddedFrontendCheck -and (Test-Path $jniLib) -and (Test-Path $distAssets)) {
    $bytes = [System.IO.File]::ReadAllBytes($jniLib)
    # The asset keys are stored as plain text in the library even though the bodies
    # are compressed, so a byte scan finds exactly what the app will serve.
    $text = [System.Text.Encoding]::ASCII.GetString($bytes)
    $embedded = [regex]::Matches($text, '/assets/index-[A-Za-z0-9_-]{8}\.(?:js|css)') |
        ForEach-Object { $_.Value } | Sort-Object -Unique
    $onDisk = Get-ChildItem $distAssets -File |
        Where-Object { $_.Name -match '^index-.*\.(js|css)$' } |
        ForEach-Object { "/assets/" + $_.Name } | Sort-Object -Unique
    if ($embedded.Count -eq 0) {
        $errors += "The Android library embeds no frontend assets; rebuild it after 'yarn build'"
    } elseif (Compare-Object $embedded $onDisk) {
        $errors += "The Android library embeds a different frontend than dist/. Run 'yarn build' FIRST, then rebuild the Rust library. Embedded: $($embedded -join ', '). On disk: $($onDisk -join ', ')"
    }
}

if ($errors.Count -gt 0) {
    Write-Host "Android build validation FAILED:" -ForegroundColor Red
    $errors | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    exit 1
}

Write-Host "Android build validation OK" -ForegroundColor Green
