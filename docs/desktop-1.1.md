# HPAY Desktop 1.1

## Running a node

Both Windows editions use the same wallet profile. Back up your encrypted wallet before upgrading. Light omits the node executable. Full includes it in `hacash/fullnode.exe` next to the wallet. The desktop executable has a build-time SHA-256 pin for the matching node. A manually selected executable is a separate trust decision and is run during the version probe. Only select a binary whose source you trust.

1. Open **Full Node** and choose **Start my node**. The first sync requires peers, network bandwidth, disk space and time. Mining is off.
2. The wallet stays on its current connection during sync. Wait for the mainnet block-one check, a recent tip and a connected peer. On Windows the one-click switch also checks the listener PID. If the OS cannot report it, HPAY keeps the switch disabled.
3. Choose **Use my full node**. This turns off automatic failover. Stopping your local node now interrupts access until you restart it or switch endpoints. The default API listens on loopback port 8080.
4. Startup with HPAY is opt-in. Closing HPAY stops its own child. HPAY does not stop independently started processes. Switching to Light changes the connection, so stop the child and turn off startup separately if desired.

HPAY stores new sled data under `%LOCALAPPDATA%\HacashWallet\chain\mainnet-1.4.1-db1-sled`. The old node database and edited config are preserved. Update checks consult HPAY desktop releases. Node replacement is manual and requires a compatible bundle.

HPAY 1.1.2 always starts a managed Hacash 1.4.1 DB1 node with `HACASH_DB_SYNC=1`. Synchronous writes can slow initial sync. On shutdown HPAY allows up to 90 seconds to finish saving the current batch. Wait for the process to exit before restarting.

This setting cannot repair an earlier inconsistent database. If startup reports a state root or canonical height index mismatch, preserve the affected folder and logs. HPAY leaves the existing files in place. To sync again, stop the node and select a fresh data root using `HACASH_WALLET_NODE_DATA` before opening HPAY. Keep the original chain and wallet files.

## HUSD

Use the **HUSD** selection in Send or Receive on Hacash mainnet. For example, 12.50 HUSD represents 12,500,000 atomic units. A QR is the Hacash address only. The sender must select asset #1027 separately. Sending directly from another chain is unsupported.

The wallet binds the serial, amount, fee and recipient to the reviewed L1 transaction. It retains existing authorization requirements, including configured security keys or biometrics. The node must report the canonical mainnet anchor and a height at or beyond 787940. If it implements the 1.4.1 asset endpoint, the decimal scale, ticker and serial must also match. Legacy nodes without the endpoint use mainnet plus serial. A missing asset list displays an unavailable balance. A different token with the same ticker is never selected by name.

Submitted transfers remain pending until the configured node reports their hash in a block. Open History to refresh. HUSD transfers use L1 with fees in HAC. The application does not operate a bridge, quote a guaranteed exchange rate, swap assets or send HUSD via Fast Pay.

## Transfers and portfolio

Desktop and Android support mainnet HUSD and address QR codes. Select Send or Receive on a dashboard card to choose an asset. In History, manually scan incoming and outgoing transfers on the selected node. Each request reads up to 20 blocks and 48 transactions. Continue to load older pages, or enter a block height on desktop. The view requests block data and filters addresses locally. It checks the block hash, transaction position and continuation across pages. A node can report incomplete information. This view covers transfer actions the node exposes. It does not index mining rewards, contract events or channel traffic. The separate device log includes locally submitted transactions.

The desktop portfolio shows sampled holdings valued at the latest quotes for 24 hours, 7 days or 30 days. HUSD is excluded. Historical prices are unavailable. The chart retains encrypted readings when an eligible wallet is unlocked with local history enabled. Clearing history also removes the readings. Vault rotation clears the local chart. Without retained data the chart uses the current session.

## Local recovery copy

In Security, enable an encrypted local backup using your wallet password. HPAY verifies the recovery plan before writing HPAY-recovery.json in the wallet data directory. It refreshes on the next password unlock after 24 hours. Check recovery validates the stored copy against the live address without applying the plan. A failed check means you should create a new verified backup. Keep a separate offline export in case of disk loss. Disabling local backups, rotating vault protection or resetting the profile removes the rolling copy. The copy excludes local history and the separate Agent Wallet.

## Private alerts on desktop

Open Privacy and select either alert. HPAY displays them only inside the active, unlocked wallet. It stores the two choices on this device. Alerts omit amounts and addresses.

The payment alert checks balances through the selected node every 15 seconds, including outside the dashboard. Hiding balances pauses it. Two readings can indicate an increase, including a change unrelated to a payment. Confirm the transaction independently before relying on it. The sync alert requires progress by the same locally managed process, a confirmed mainnet anchor, a fresh tip and connected peers.

## Updates

The desktop can check GitHub for new stable versions with an opt-in notice. The Windows 1.1.2 distribution has no Authenticode signature. Windows may show an unknown publisher warning. Install manually from the official release only. Verify the downloaded file against `SHA256SUMS-v1.1.2-desktop.txt` and run `gh attestation verify FILENAME --repo Moskyera/hacash-wallet --source-ref refs/tags/v1.1.2-desktop` before using it. A checksum alone cannot verify the publisher. Existing 1.1.2 trial installations use the same version number and need a manual download.

The 1.1.2 desktop release excludes the Agent mainnet pilot. Keep Fast Pay channels unfunded. The official DB1 node lacks the network-bound submission and capability APIs required by the Hub. Initial mainnet sync and a restart were tested. Full synchronization, funded transfers, biometric hardware and upgrades on a fresh machine still need separate verification.

## Reproducible source selection

Use PowerShell 7 on Windows x64, a Rust toolchain compatible with the lockfiles, Visual Studio C++ tools, WebView2, Node.js and Yarn Classic. The existing pinned fullnodedev libraries continue to provide the wallet's local protocol codecs, PQC and channel APIs. The managed full node is a separate pinned process. Do not replace the SDK checkout with the full node checkout.

From the wallet root, with the two sibling directories initially absent, run

```powershell
./scripts/checkout-fullnode.ps1
git clone --no-checkout https://github.com/hacash/fullnode.git ../fullnode
git -C ../fullnode -c core.autocrlf=false checkout --detach a22f7622971c9f514d2798e6738b2d88303725c4
yarn --cwd apps/desktop install --frozen-lockfile
yarn --cwd apps/mobile install --frozen-lockfile
yarn --cwd apps/mobile build
./scripts/package-hpay-windows.ps1
```

The script checks both source revisions, builds the node, embeds its digest into the desktop binary and generates two unsigned NSIS installers under `target/hpay-windows`. No release is published. A plain desktop build without a pin cannot auto-run a bundled node.

## Checks

```powershell
yarn --cwd apps/desktop test
cargo test --locked -p hacash-wallet-core --lib -- --test-threads=2
cargo test --locked -p wallet-tauri-common --features desktop --lib
cargo test --locked -p wallet-tauri-common --features desktop --test acl_inventory
$env:HPAY_TEST_FULLNODE = (Resolve-Path ../fullnode/target/release/fullnode.exe).Path
$env:HPAY_FULLNODE_SHA256 = (Get-FileHash $env:HPAY_TEST_FULLNODE).Hash.ToLowerInvariant()
cargo test --locked -p wallet-tauri-common --features desktop --test node_supervisor_official -- --ignored --nocapture --test-threads=1
./scripts/test-official-node.ps1 -Binary $env:HPAY_TEST_FULLNODE -Scratch (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
```

These last two checks use loopback only. They exercise restart, ownership, real API responses and an unsigned HUSD fixture without a funded wallet or broadcast. For release qualification, separately test a fully synchronized node, physical authorization and live receipt confirmation with a dedicated test wallet. Do not use the development preview's simulated numbers for verification.
