# HPAY Fast Pay Hub for Windows x64

This package includes a dedicated Hacash mainnet DB1 operator node and a separate Fast Pay Hub. **Use only for a bounded, trusted pilot.** A Hub confirmation records coordinated L2 state. The Hub must cooperate to close a channel. This rail has no unilateral L1 exit, so an unavailable Hub can leave funds locked. Each wallet must explicitly accept this dependency.

Verify the archive against the published SHA-256 manifest and GitHub build provenance before running anything. Extract the entire package to one private, permanent local folder. Use a standard Windows account. Keep the two launchers, both executables, `hpay-db1.ini` and `preflight.ps1` together. Windows PowerShell 5.1 must be permitted to run the verified script by your local policy.

| Program | Listens on | Persistent data in the package folder |
| --- | --- | --- |
| `hpay-db1-node.exe` | `127.0.0.1:8080` | `hpay_hub_mainnet_db1\` |
| `fast-pay-hub.exe` | `127.0.0.1:8790` | `hub-state.sealed.json` and associated journal files |

## 1. Start the operator node

Close any other program using port 8080. Open Command Prompt in the package folder and run `START-NODE.bat`. Leave this window running. The node connects to outbound peers, uses full validation and synchronous database writes, and keeps mining disabled. Its local API supplies the Hub-specific bound submission capability. Keep the packaged INI unchanged and separate from any wallet or miner database.

A first sync can take time. In a second Command Prompt in the package folder, run

```bat
powershell.exe -NoProfile -File .\preflight.ps1
```

Wait for the ready message. The probe checks `/query/capabilities`, DB1, mainnet block one and network identity, consecutive heights, a recent tip, at least one measured peer, transaction readiness and bound submission. If blocked, check your clock, outbound connectivity and whether the correct program owns port 8080.

## 2. Configure and start the Hub

Use a dedicated low-balance Hub address. The Hub signs channel bills automatically. Provision the following values for the private Hub process only, using your secure secret manager. Never enter private keys into a launcher, command history or shared file. Preserve the same keys across restarts.

| Required variable | Value |
| --- | --- |
| `HACASH_HUB_ADDRESS` | Dedicated Hub address |
| `HACASH_HUB_SECRET_HEX` | Corresponding signing key, 64 hex characters |
| `HACASH_HUB_STATE_KEY_HEX` | Separate random 32-byte state key, hex encoded |
| `HACASH_HUB_JOURNAL_KEY_HEX` | Separate random 32-byte journal key, hex encoded |
| `HACASH_HUB_DEPLOYMENT_PROFILE` | `mainnet-bounded-pilot` |
| `HACASH_HUB_MAINNET_ALLOWED_USERS` | One or more pilot addresses, comma-separated without spaces |
| `HACASH_HUB_MAINNET_MAX_PAYMENT_HAC_ZHU` | Per-payment cap from 100,000 to 100,000,000 Zhu |
| `HACASH_HUB_MAINNET_MAX_CHANNEL_FUNDING_HAC_ZHU` | Channel cap at least the payment cap, up to 1,000,000,000 Zhu |
| `HACASH_HUB_MAINNET_MAX_AGGREGATE_TVL_HAC_ZHU` | Aggregate cap at least the channel cap, up to 10,000,000,000 Zhu |

Enter caps as decimal digits without separators. One HAC equals 100,000,000 Zhu. Begin with small limits. Wallet fees are zero. The supplied node requires no API token.

Run `START-HUB.bat` with those values in its process environment. The launcher reports missing names, verifies the explicit profile and limits, and checks node readiness before starting. Remove any custom listen or node URL overrides. Neither launcher generates keys.

## 3. Check both endpoints

```bat
curl.exe --noproxy "*" http://127.0.0.1:8790/v1/health
curl.exe --noproxy "*" http://127.0.0.1:8790/v1/readiness/mainnet
```

Health confirms the process is responding. Keep traffic off until `payments_enabled` is true and the signer, authenticated storage, node, allowlist and caps are ready. Investigate failed checks. An independent rollback witness is absent by default. The separate trustless profile remains blocked pending an independent anchor and a unilateral L1 dispute path.

Keep ports 8080 and 8790 private. Publish only the Hub through an HTTPS reverse proxy. Forwarded client IPs are ignored by default. If you set `HACASH_HUB_TRUSTED_PROXY_IP`, use the proxy's exact socket IP and have it overwrite one `X-Real-IP` header.

## Restart and upgrade

Start the node first and use the same local folder and protected keys on every restart. For an upgrade, drain traffic, stop the Hub and then stop the node cleanly. Make a secure offline backup of the complete Hub state and journal, and preserve the keys separately. Verify the new release and replace only the packaged programs, scripts, INI and documentation in place. Keep `hub-state.sealed.json`, all journal files and `hpay_hub_mainnet_db1\` intact. Never resume from an empty folder or restore older signing state over newer channel activity. Repeat both readiness checks before accepting traffic.
