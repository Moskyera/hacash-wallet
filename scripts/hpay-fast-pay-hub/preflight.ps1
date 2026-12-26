param([ValidateSet('Probe','CheckHub','StartNode')][string]$Mode = 'Probe')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

function Test-NumberValue($Value) {
    return ($Value -is [int] -or $Value -is [long])
}

function Test-TrueValue($Value) {
    return ($Value -is [bool] -and $Value)
}

function Assert-NodeReady($Status, [long]$Now) {
    $s = $Status
    if ($s -isnot [pscustomobject] -or !(Test-NumberValue $s.ret) -or $s.ret -ne 0 -or
        !(Test-NumberValue $s.api_version) -or $s.api_version -ne 1 -or
        !(Test-NumberValue $s.node.database_version) -or $s.node.database_version -ne 1 -or
        !(Test-TrueValue $s.api.transaction_submit_bound)) {
        throw 'Use the supplied HPAY DB1 operator node with bound transaction submission.'
    }
    $c = $s.chain
    $n = $s.network
    if (!(Test-NumberValue $c.id) -or $c.id -ne 0 -or !(Test-TrueValue $c.mainnet) -or
        $n.kind -isnot [string] -or $n.kind -cne 'mainnet' -or
        $n.node_profile_id -isnot [string] -or $n.node_profile_id -cne 'hacash-mainnet' -or
        !(Test-NumberValue $n.transaction_format_version) -or $n.transaction_format_version -ne 2 -or
        $n.instance_id -isnot [string] -or $n.instance_id -cne '5a310ec0f487a37156a182c67778495f66e5c7502f9871829edc790023b123cf' -or
        $n.block_1_hash -isnot [string] -or $n.block_1_hash -cne '001e231cb03f9938d54f04407797b8188f0375eb10f0bcb426dccae87dcadb56') {
        throw 'Wait for block one and check Hacash mainnet identity.'
    }
    $sync = $s.sync
    $tip = $sync.tip_timestamp_unix
    if (!(Test-NumberValue $c.height) -or $c.height -lt 765432 -or $c.height -eq [long]::MaxValue -or
        !(Test-NumberValue $c.next_height) -or $c.next_height -ne ($c.height + 1L) -or
        !(Test-NumberValue $sync.max_tip_age_seconds) -or $sync.max_tip_age_seconds -ne 3600 -or
        !(Test-NumberValue $tip) -or $tip -lt ($Now - 3600) -or $tip -gt ($Now + 60) -or
        $sync.inhibited -isnot [bool] -or $sync.inhibited -or
        !(Test-TrueValue $sync.fresh) -or !(Test-TrueValue $n.transaction_ready)) {
        throw 'Wait for a synchronized, transaction-ready node. Check the system clock.'
    }
    if (!(Test-TrueValue $s.peers.measured) -or !(Test-NumberValue $s.peers.total) -or $s.peers.total -lt 1) {
        throw 'Check P2P connectivity. A measured, connected peer is required.'
    }
}

function Assert-HubPolicy($Values) {
    if ($Values['HACASH_HUB_DEPLOYMENT_PROFILE'] -cne 'mainnet-bounded-pilot') {
        throw 'Set HACASH_HUB_DEPLOYMENT_PROFILE to mainnet-bounded-pilot.'
    }
    foreach ($user in ([string]$Values['HACASH_HUB_MAINNET_ALLOWED_USERS'] -split ',')) {
        if ($user -cnotmatch '\A[1-9A-HJ-NP-Za-km-z]{30,40}\z') {
            throw 'A valid pilot allowlist is required.'
        }
    }
    $limits = [ordered]@{ PAYMENT = 100000000; CHANNEL_FUNDING = 1000000000; AGGREGATE_TVL = 10000000000L }
    $minimum = 100000
    foreach ($kind in $limits.Keys) {
        $cap = $Values["HACASH_HUB_MAINNET_MAX_$($kind)_HAC_ZHU"]
        if ($cap -cnotmatch '\A[1-9][0-9]{0,10}\z' -or [long]$cap -lt $minimum -or [long]$cap -gt $limits[$kind]) {
            throw "Check the $kind pilot limit in Zhu."
        }
        $minimum = [long]$cap
    }
    if (($Values['HACASH_HUB_NODE_URL'] -and $Values['HACASH_HUB_NODE_URL'] -cne 'http://127.0.0.1:8080') -or
        ($Values['HACASH_HUB_LISTEN'] -and $Values['HACASH_HUB_LISTEN'] -cne '127.0.0.1:8790')) {
        throw 'Remove network overrides. These launchers require the packaged loopback endpoints.'
    }
}

function Get-LocalCapabilities {
    Add-Type -AssemblyName System.Net.Http
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.UseProxy = $false
    $handler.UseCookies = $false
    $handler.AllowAutoRedirect = $false
    $client = [Net.Http.HttpClient]::new($handler)
    try {
        $client.Timeout = [TimeSpan]::FromSeconds(8)
        $client.MaxResponseContentBufferSize = 1048576
        if ($env:HACASH_NODE_API_TOKEN) {
            if ($env:HACASH_NODE_API_TOKEN -cnotmatch '\A[A-Za-z0-9._~-]{16,256}\z') { throw 'Invalid token format' }
            $client.DefaultRequestHeaders.Add('x-api-token', $env:HACASH_NODE_API_TOKEN)
        }
        $response = $client.GetAsync('http://127.0.0.1:8080/query/capabilities').GetAwaiter().GetResult()
        try {
            if ([int]$response.StatusCode -ne 200) { throw 'Unexpected status' }
            $body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            if ($body -notmatch '^\s*\{') { throw 'Expected an object' }
            return ConvertFrom-Json -InputObject $body -ErrorAction Stop
        } finally { $response.Dispose() }
    } catch {
        throw 'Check START-NODE.bat and the operator API on 127.0.0.1:8080.'
    } finally { $client.Dispose() }
}

function Assert-NodeConfig([string]$Directory) {
    $config = Join-Path $Directory 'hpay-db1.ini'
    $data = Join-Path $Directory 'hpay_hub_mainnet_db1'
    foreach ($path in @($config, $data)) {
        if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Use the original INI and a dedicated DB1 folder without links.'
        }
    }
    $bytes = [IO.File]::ReadAllBytes($config)
    $text = [Text.Encoding]::ASCII.GetString($bytes) -replace '\r\n', [char]10
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($text))).Replace('-', '')
    } finally { $sha.Dispose() }
    if ($hash -cne '6503CB8030A17E127AFD03D796F9582C2E80CF95F5A6C22E1EBBFD56E132408A' -or
        (Test-Path -LiteralPath (Join-Path $data 'state_v8'))) {
        throw 'Restore the packaged hpay-db1.ini and its dedicated DB1 directory.'
    }
}

function New-NodeStartInfo([string]$Directory) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.UseShellExecute = $false
    $start.WorkingDirectory = $Directory
    $start.FileName = Join-Path $Directory 'hpay-db1-node.exe'
    $start.Arguments = 'hpay-db1.ini'
    $start.EnvironmentVariables.Clear()
    $start.EnvironmentVariables['SystemRoot'] = $env:SystemRoot
    $start.EnvironmentVariables['PATH'] = Join-Path $env:SystemRoot 'System32'
    $start.EnvironmentVariables['HACASH_DB_SYNC'] = '1'
    return $start
}

# Tests dot-source these pure checks without opening a socket or starting a process.
if ($MyInvocation.InvocationName -eq '.') { return }
try {
    if ($Mode -eq 'StartNode') {
        Assert-NodeConfig $PSScriptRoot
        $start = New-NodeStartInfo $PSScriptRoot
        if (!(Test-Path -LiteralPath $start.FileName -PathType Leaf)) { throw 'Missing hpay-db1-node.exe.' }
        Write-Host 'Starting HPAY DB1 on 127.0.0.1:8080. Keep this window open.'
        Write-Host 'Check sync in a second window with powershell.exe -NoProfile -File .\preflight.ps1'
        $node = [Diagnostics.Process]::Start($start)
        $node.WaitForExit()
        exit $node.ExitCode
    }
    if ($Mode -eq 'CheckHub') {
        Assert-HubPolicy @{
            HACASH_HUB_DEPLOYMENT_PROFILE = $env:HACASH_HUB_DEPLOYMENT_PROFILE
            HACASH_HUB_MAINNET_ALLOWED_USERS = $env:HACASH_HUB_MAINNET_ALLOWED_USERS
            HACASH_HUB_MAINNET_MAX_PAYMENT_HAC_ZHU = $env:HACASH_HUB_MAINNET_MAX_PAYMENT_HAC_ZHU
            HACASH_HUB_MAINNET_MAX_CHANNEL_FUNDING_HAC_ZHU = $env:HACASH_HUB_MAINNET_MAX_CHANNEL_FUNDING_HAC_ZHU
            HACASH_HUB_MAINNET_MAX_AGGREGATE_TVL_HAC_ZHU = $env:HACASH_HUB_MAINNET_MAX_AGGREGATE_TVL_HAC_ZHU
            HACASH_HUB_NODE_URL = $env:HACASH_HUB_NODE_URL
            HACASH_HUB_LISTEN = $env:HACASH_HUB_LISTEN
        }
    }
    $capabilities = Get-LocalCapabilities
    Assert-NodeReady $capabilities ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
    Write-Host 'Local HPAY DB1 mainnet node is ready. Check Hub readiness separately.'
} catch {
    if ($_.Exception.GetType() -eq [System.Management.Automation.RuntimeException]) {
        [Console]::Error.WriteLine($_.Exception.Message)
    } else {
        [Console]::Error.WriteLine('Preflight failed. Check the package and operator node capabilities.')
    }
    exit 1
}
