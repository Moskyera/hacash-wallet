# HPAY Desktop 1.1

## Running a node

Both Windows editions use the same wallet profile. Back up your encrypted wallet before upgrading. Light omits the node executable. Full includes it in `hacash/fullnode.exe` next to the wallet. The desktop executable has a build-time SHA-256 pin for the matching node. A manually selected executable is a separate trust decision and is run during the version probe. Only select a binary whose source you trust.

1. Open **Full Node** and choose **Start my node**. The first sync requires peers, network bandwidth, disk space and time. Mining is off.
2. The wallet stays on its current connection during sync. Wait for the mainnet block-one check, a recent tip and a connected peer. On Windows the one-click switch also checks the listener PID. If the OS cannot report it, HPAY keeps the switch disabled.
3. Choose **Use my full node**. This turns off automatic failover. Stopping your local node now interrupts access until you restart it or switch endpoints. The default API listens on loopback port 8080.
4. Startup with HPAY is opt-in. Closing HPAY stops its own child. HPAY does not stop independently started processes. Switching to Light changes the connection, so stop the child and turn off startup separately if desired.

HPAY stores new sled data under `%LOCALAPPDATA%\HacashWallet\chain\mainnet-1.4.1-db1-sled`. The old node database and edited config are preserved. Update checks consult HPAY desktop releases. Node replacement is manual and requires a compatible bundle.

## HUSD

Use the **HUSD** selection in Send or Receive on Hacash mainnet. For example, 12.50 HUSD represents 12,500,000 atomic units. A QR is the Hacash address only. The sender must select asset #1027 separately. Sending directly from another chain is unsupported.

The wallet binds the serial, amount, fee and recipient to the reviewed L1 transaction. It retains existing authorization requirements, including configured security keys or biometrics. The node must report the canonical mainnet anchor and a height at or beyond 787940. If it implements the 1.4.1 asset endpoint, the decimal scale, ticker and serial must also match. Legacy nodes without the endpoint use mainnet plus serial. A missing asset list displays an unavailable balance. A different token with the same ticker is never selected by name.

Submitted transfers remain pending until the configured node reports their hash in a block. Open History to refresh. This is a local outgoing log subject to the wallet's privacy settings. There is no incoming transaction index, peg guarantee, bridge, swap or HUSD Fast Pay integration.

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
