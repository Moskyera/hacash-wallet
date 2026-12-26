# Local-only compatibility smoke test. Never signs, submits, mines, or reads a vault.
param(
  [Parameter(Mandatory)][string]$Binary,
  [Parameter(Mandatory)][string]$Scratch,
  [int]$Port = 39147
)
$ErrorActionPreference = 'Stop'
$Binary = (Resolve-Path -LiteralPath $Binary).Path
$Scratch = (New-Item -ItemType Directory -Path $Scratch).FullName
$ini = Join-Path $Scratch 'smoke.ini'
$data = Join-Path $Scratch 'chain'
if ($env:HACASH_DATA_DIR) {throw "Unset HACASH_DATA_DIR before testing to protect your chain data"}
@"
[engine]
data_dir = $data
fast_sync = false
[server]
enable = true
listen_ip = 127.0.0.1
listen_port = $Port
[p2p]
listen_ip = 127.0.0.1
listen_port = 0
accept_nodes = false
find_nodes = false
use_stable_nodes = false
boot_nodes = 127.0.0.1:1
"@ | Set-Content -LiteralPath $ini -Encoding ascii
$log = Join-Path $Scratch "node.log"
$errLog = Join-Path $Scratch "error.log"
$node = Start-Process -FilePath $Binary -ArgumentList ('"' + $ini + '"') -WorkingDirectory $Scratch -WindowStyle Hidden -PassThru -RedirectStandardOutput $log -RedirectStandardError $errLog
try {
  $base = "http://127.0.0.1:$Port"
  for ($i=0; $i -lt 80; $i++) {
    if ($node.HasExited) { Get-Content $log,$errLog; throw "Node exited" }
    try { $s = Invoke-RestMethod "$base/status" -TimeoutSec 1; break }
    catch { Start-Sleep -Milliseconds 250 }
  }
  if ($null -eq $s -or $s.chain_id -ne 0 -or $s.height -ne 0 -or $s.peers -ne 0) {throw "Unexpected status"}
  $s | ConvertTo-Json -Compress
  $from = '1AVRuFXNFi3rdMrPH4hdqSgFrEBnWisWaS'
  foreach ($path in @("query/balance?address=$from&unit=mei&diamonds=true&assets=true","query/fee/average?consumption=166&tx_type=1&unit=mei","query/asset?serial=1027","query/latest")) {
    $result = Invoke-RestMethod "$base/$path" -TimeoutSec 3
    $result | ConvertTo-Json -Depth 6 -Compress
    if ($result.ret -ne 0) { throw "Read failed on $path" }
  }
  try { Invoke-WebRequest "$base/query/capabilities" -TimeoutSec 3 | Select-Object StatusCode,Content }
  catch { Write-Output ("Capabilities status " + [int]$_.Exception.Response.StatusCode) }
  $payload = @{main_address=$from; timestamp=1700000000; fee='1:244'; actions=@(@{kind=17;to='0x00d3234881daaf07d4562308104401b003328c3744';asset=@{serial=1027; amount=12500000}})} | ConvertTo-Json -Depth 6 -Compress
  $tx = Invoke-RestMethod "$base/create/transaction" -TimeoutSec 5 -Method Post -Body $payload -ContentType 'application/json'
  $tx | ConvertTo-Json -Depth 5 -Compress
  if ($tx.ret -ne 0 -or !$tx.body) { throw "Unsigned HUSD transaction build failed" }
} finally {
  if (!$node.HasExited) { Stop-Process -InputObject $node; $node.WaitForExit() }
}
