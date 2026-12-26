# From a clean HPAY checkout with the pinned SDK and npm dependencies present.
# Build both editions from the same wallet executable. No publishing or signing.
param(
  [string]$NodeRoot = (Join-Path $PSScriptRoot '../../fullnode'),
  [string]$Destination = (Join-Path $PSScriptRoot '../target/hpay-windows'),
  [switch]$ReleasePipeline
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$NodeRoot = (Resolve-Path -LiteralPath $NodeRoot).Path
$Destination = (New-Item -ItemType Directory -Force -Path $Destination).FullName
$desktop = Join-Path $root 'apps/desktop'
$version = (Get-Content (Join-Path $desktop 'package.json') -Raw | ConvertFrom-Json).version
$revision = (Get-Content (Join-Path $root '.github/official-fullnode-revision') -Raw).Trim()
$sdk = Join-Path $root '../hacash-fullnodedev'
$expectedSdk = (Get-Content (Join-Path $root '.github/fullnode-revision') -Raw).Trim()
foreach ($source in @(@{dir=$NodeRoot; sha=$revision},@{dir=$sdk; sha=$expectedSdk})) {
  if ($source.sha -cnotmatch '^[0-9a-f]{40}$') { throw 'Required full node commit pin is invalid.' }
  $head = git -C $source.dir rev-parse HEAD
  if ($LASTEXITCODE -ne 0 -or $head -ne $source.sha) { throw "Unexpected source revision in $($source.dir)" }
  $changes = git -C $source.dir status --porcelain --untracked-files=normal
  if ($LASTEXITCODE -ne 0 -or $changes) {throw "Use a clean source checkout at $($source.dir)"}
}
function Assert-BuildStep([string]$step) {
  if ($LASTEXITCODE -ne 0) {throw "$step failed (exit $LASTEXITCODE)"}
}
$previousPin = $env:HPAY_FULLNODE_SHA256
$previousTestNode = $env:HPAY_TEST_FULLNODE
Push-Location $NodeRoot
try {
  cargo build --locked --release -p app --bin fullnode
  Assert-BuildStep 'Official Hacash node'
  $node = (Resolve-Path -LiteralPath 'target/release/fullnode.exe').Path
  $env:HPAY_FULLNODE_SHA256 = (Get-FileHash -LiteralPath $node -Algorithm SHA256).Hash.ToLowerInvariant()
  Set-Location $desktop
  & (Join-Path $desktop 'generate-app-icons.ps1')
  Assert-BuildStep 'HPAY launcher icons'
  node node_modules/typescript/bin/tsc
  Assert-BuildStep 'TypeScript'
  node node_modules/vite/bin/vite.js build
  Assert-BuildStep 'Vite'
  $walletArgs = @('build','--manifest-path','src-tauri/Cargo.toml','--release','--locked','-p','hacash-wallet')
  # Production L1 wallet. Mainnet Agent channels depend on a separate Hub stack.
  cargo @walletArgs
  Assert-BuildStep 'HPAY'
  $wallet = Join-Path $root 'target/release/hacash-wallet.exe'
  $original = Join-Path $root 'target/hpay-before-bundle.exe'
  Copy-Item -LiteralPath $wallet -Destination $original -Force
  $configFile = Join-Path $root 'target/hpay-full.conf.json'
  $map = @{}
  $map[$node.Replace('\','/')] = 'hacash/fullnode.exe'
  @{bundle=@{resources=$map}} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $configFile -Encoding utf8NoBOM
  foreach ($edition in @('Light','Full')) {
    # Tauri patches the PE at bundle time. Each edition starts with the original.
    Copy-Item -LiteralPath $original -Destination $wallet -Force
    $bundles = if ($ReleasePipeline -and $edition -eq 'Light') { 'nsis,msi' } else { 'nsis' }
    $argsForBundle = @('node_modules/@tauri-apps/cli/tauri.js','bundle','--ci','-b',$bundles)
    if ($edition -eq 'Full') { $argsForBundle += @('--config',$configFile) }
    node @argsForBundle
    Assert-BuildStep "$edition installer"
    $script = Get-Content -LiteralPath (Join-Path $root 'target/release/nsis/x64/installer.nsi') -Raw
    $nodeEntry = $script.Contains('"/oname=hacash\fullnode.exe"')
    if ($nodeEntry -ne ($edition -eq 'Full')) { throw "Incorrect full node payload for $edition" }
    if ((Get-FileHash -LiteralPath $node -Algorithm SHA256).Hash -ne $env:HPAY_FULLNODE_SHA256) {
      throw "Full node changed while packaging $edition"
    }
    $built = Join-Path $root "target/release/bundle/nsis/HPAY_${version}_x64-setup.exe"
    $target = Join-Path $Destination "HPAY-$version-Windows-x64-$edition-setup.exe"
    Copy-Item -LiteralPath $built -Destination $target
    Get-FileHash -LiteralPath $target -Algorithm SHA256
  }
  Copy-Item -LiteralPath $original -Destination $wallet -Force
  if ($ReleasePipeline) {
    Set-Location $root
    $env:HPAY_TEST_FULLNODE = $node
    cargo test --locked -p wallet-tauri-common --features desktop --test node_supervisor_official -- --ignored --nocapture --test-threads=1
    Assert-BuildStep 'HPAY supervised full node lifecycle'
  }
} finally {
  $env:HPAY_FULLNODE_SHA256 = $previousPin
  $env:HPAY_TEST_FULLNODE = $previousTestNode
  Pop-Location
}
