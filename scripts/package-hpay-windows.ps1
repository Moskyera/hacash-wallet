# From a clean HPAY checkout with the pinned SDK and npm dependencies present.
# Build both editions from the same wallet executable. No publishing or signing.
param(
  [string]$NodeRoot = (Join-Path $PSScriptRoot '../../fullnode'),
  [string]$Destination = (Join-Path $PSScriptRoot '../target/hpay-windows')
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$NodeRoot = (Resolve-Path -LiteralPath $NodeRoot).Path
$Destination = (New-Item -ItemType Directory -Force -Path $Destination).FullName
$desktop = Join-Path $root 'apps/desktop'
$version = (Get-Content (Join-Path $desktop 'package.json') -Raw | ConvertFrom-Json).version
$revision = 'a22f7622971c9f514d2798e6738b2d88303725c4'
$sdk = Join-Path $root '../hacash-fullnodedev'
$expectedSdk = (Get-Content (Join-Path $root '.github/fullnode-revision') -Raw).Trim()
foreach ($source in @(@{dir=$NodeRoot; sha=$revision},@{dir=$sdk; sha=$expectedSdk})) {
  $head = git -C $source.dir rev-parse HEAD
  if ($LASTEXITCODE -ne 0 -or $head -ne $source.sha) { throw "Unexpected source revision in $($source.dir)" }
  $changes = git -C $source.dir status --porcelain --untracked-files=normal
  if ($LASTEXITCODE -ne 0 -or $changes) {throw "Use a clean source checkout at $($source.dir)"}
}
function Assert-BuildStep([string]$step) {
  if ($LASTEXITCODE -ne 0) {throw "$step failed (exit $LASTEXITCODE)"}
}
$previousPin = $env:HPAY_FULLNODE_SHA256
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
  cargo build --manifest-path src-tauri/Cargo.toml --release --locked -p hacash-wallet
  Assert-BuildStep 'HPAY'
  $configFile = Join-Path $root 'target/hpay-full.conf.json'
  $map = @{}
  $map[$node.Replace('\','/')] = 'hacash/fullnode.exe'
  @{bundle=@{resources=$map}} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $configFile -Encoding utf8NoBOM
  foreach ($edition in @('Light','Full')) {
    $argsForBundle = @('node_modules/@tauri-apps/cli/tauri.js','bundle','--ci','-b','nsis')
    if ($edition -eq 'Full') { $argsForBundle += @('--config',$configFile) }
    node @argsForBundle
    Assert-BuildStep "$edition installer"
    $built = Join-Path $root "target/release/bundle/nsis/HPAY_${version}_x64-setup.exe"
    $target = Join-Path $Destination "HPAY-$version-Windows-x64-$edition-setup.exe"
    Copy-Item -LiteralPath $built -Destination $target
    Get-FileHash -LiteralPath $target -Algorithm SHA256
  }
} finally {
  $env:HPAY_FULLNODE_SHA256 = $previousPin
  Pop-Location
}
