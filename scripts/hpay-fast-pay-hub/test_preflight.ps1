# Run on Windows without a node, network, operator credentials or a wallet.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'preflight.ps1')

function Assert-Refused([scriptblock]$Action, [string]$Label) {
    try { & $Action } catch { return }
    throw "Accepted an invalid $Label"
}

$fixture = @'
{
  "ret":0,"api_version":1,"node":{"database_version":1},"api":{"transaction_submit_bound":true},
  "chain":{"mainnet":true,"id":0,"height":805000,"next_height":805001},
  "network":{"kind":"mainnet","node_profile_id":"hacash-mainnet","transaction_format_version":2,
    "block_1_hash":"001e231cb03f9938d54f04407797b8188f0375eb10f0bcb426dccae87dcadb56",
    "instance_id":"5a310ec0f487a37156a182c67778495f66e5c7502f9871829edc790023b123cf","transaction_ready":true},
  "sync":{"tip_timestamp_unix":9999,"max_tip_age_seconds":3600,"fresh":true,"inhibited":false},
  "peers":{"measured":true,"total":1}
}
'@
Assert-NodeReady (ConvertFrom-Json $fixture) 10000
foreach ($change in @(
    { $bad.ret = $false }, { $bad.api_version = '1' }, { $bad.node.database_version = 8 },
    { $bad.api.transaction_submit_bound = 1 }, { $bad.api.transaction_submit_bound = $false },
    { $bad.chain.id = $false }, { $bad.chain.mainnet = 'true' }, { $bad.chain.next_height++ },
    { $bad.chain.height = 765431; $bad.chain.next_height = 765432 },
    { $bad.network.kind = 'testnet' }, { $bad.network.block_1_hash = 'wrong' },
    { $bad.network.transaction_ready = $false }, { $bad.network.instance_id = 'wrong' },
    { $bad.sync.tip_timestamp_unix = 1 }, { $bad.sync.tip_timestamp_unix = 10100 },
    { $bad.sync.fresh = 'true' }, { $bad.sync.inhibited = $true }, { $bad.sync.max_tip_age_seconds = 7200 },
    { $bad.peers.measured = $false }, { $bad.peers.total = $true }, { $bad.peers.total = 0 },
    { $bad.PSObject.Properties.Remove('peers') }, { $bad.PSObject.Properties.Remove('api') }
)) {
    $bad = ConvertFrom-Json $fixture
    & $change
    Assert-Refused { Assert-NodeReady $bad 10000 } "node response ($change)"
}

$valid = @{
    HACASH_HUB_DEPLOYMENT_PROFILE = 'mainnet-bounded-pilot'
    HACASH_HUB_MAINNET_ALLOWED_USERS = '1' * 34
    HACASH_HUB_MAINNET_MAX_PAYMENT_HAC_ZHU = '100000'
    HACASH_HUB_MAINNET_MAX_CHANNEL_FUNDING_HAC_ZHU = '200000'
    HACASH_HUB_MAINNET_MAX_AGGREGATE_TVL_HAC_ZHU = '300000'
}
Assert-HubPolicy $valid
foreach ($key in $valid.Keys) {
    $invalid = $valid.Clone()
    $invalid.Remove($key)
    Assert-Refused { Assert-HubPolicy $invalid } "missing $key"
}
$invalidValues = @{
    HACASH_HUB_DEPLOYMENT_PROFILE = 'development'
    HACASH_HUB_MAINNET_ALLOWED_USERS = ' 1,'
    HACASH_HUB_MAINNET_MAX_PAYMENT_HAC_ZHU = '100000001'
    HACASH_HUB_MAINNET_MAX_CHANNEL_FUNDING_HAC_ZHU = '99999'
    HACASH_HUB_MAINNET_MAX_AGGREGATE_TVL_HAC_ZHU = '10000000001'
    HACASH_HUB_LISTEN = '0.0.0.0:8790'
    HACASH_HUB_NODE_URL = 'http://example.invalid/'
}
foreach ($key in $invalidValues.Keys) {
    $invalid = $valid.Clone()
    $invalid[$key] = $invalidValues[$key]
    Assert-Refused { Assert-HubPolicy $invalid } $key
}

Assert-NodeConfig $PSScriptRoot
$start = New-NodeStartInfo $PSScriptRoot
if ($start.UseShellExecute -or $start.WorkingDirectory -ne $PSScriptRoot -or
    $start.FileName -ne (Join-Path $PSScriptRoot 'hpay-db1-node.exe') -or
    $start.Arguments -ne 'hpay-db1.ini' -or $start.EnvironmentVariables.Count -ne 3 -or
    $start.EnvironmentVariables['HACASH_DB_SYNC'] -ne '1' -or $start.EnvironmentVariables.ContainsKey('HACASH_DATA_DIR')) {
    throw 'Unsafe node launch settings.'
}
$batch = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'START-HUB.bat')
$probe = $batch.IndexOf('-Mode CheckHub')
$guard = $batch.IndexOf('if not "%ERRORLEVEL%"=="0" exit /b 1')
$run = $batch.IndexOf('"%HUB_EXE%" ^')
if ($probe -lt 0 -or $probe -gt $guard -or $guard -gt $run -or
    !$batch.Contains('--state-file "%HUB_DIR%hub-state.sealed.json"') -or
    !$batch.Contains('--listen 127.0.0.1:8790') -or !$batch.Contains('--node-url http://127.0.0.1:8080') -or
    !$batch.Contains('--deployment-profile mainnet-bounded-pilot') -or $batch -match 'ExecutionPolicy|%HACASH_HUB_.*_HEX%') {
    throw 'Unsafe Hub launch settings.'
}
Write-Host 'HPAY Windows preflight tests passed.'
