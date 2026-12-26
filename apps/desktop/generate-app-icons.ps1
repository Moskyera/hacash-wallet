# Package the same mark that WalletLogo uses, including its original margins.
$ErrorActionPreference = 'Stop'
$icons = Join-Path $PSScriptRoot 'src-tauri/icons'
$mark = Join-Path $PSScriptRoot '../../packages/wallet-ui/src/assets/hpay-mark.png'
$cli = Join-Path $PSScriptRoot 'node_modules/@tauri-apps/cli/tauri.js'
$generated = Join-Path $PSScriptRoot '../../target/hpay-desktop-icons'
if (-not (Test-Path -LiteralPath $cli)) { throw 'Install desktop dependencies before generating HPAY icons.' }

# The desktop build consumes the top-level files only. Keep the separate mobile
# icon set, safe area and adaptive launcher resources under apps/mobile.
Copy-Item -LiteralPath $mark -Destination (Join-Path $icons 'app-icon.png')
node $cli icon (Join-Path $icons 'icon-manifest.json') --output $generated
if ($LASTEXITCODE -ne 0) { throw 'Failed to generate desktop icons.' }
Get-ChildItem -LiteralPath $generated -File | Where-Object {
    $_.Extension -in @('.png', '.ico', '.icns')
} | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $icons }
Write-Host 'HPAY desktop icons generated from the shared wallet mark.'
