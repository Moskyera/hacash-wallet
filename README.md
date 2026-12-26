# HPAY Wallet

Modern, secure desktop wallet for Hacash with encrypted on-device keys, local signing, L1 payments, and L2 Fast Pay routing.

## Hacash mainnet downloads

[Choose your platform and check the SHA-256 digest](https://moskyera.github.io/). Back up your encrypted wallet offline before an upgrade. The source workspace version can be ahead of an individual platform's published build.

| Platform | Release | Installation |
|---|---|---|
| Windows x64 | [1.1.2](https://github.com/Moskyera/hacash-wallet/releases/tag/v1.1.2-desktop) | Full with Hacash 1.4.1 DB1 or Light, plus MSI and portable wallet |
| Linux x64 | [1.1.2](https://github.com/Moskyera/hacash-wallet/releases/tag/v1.1.2-desktop) | Light AppImage, Debian package or portable binary |
| Android ARM64 | [1.1.2](https://github.com/Moskyera/hacash-wallet/releases/tag/v1.1.2-mobile) | Signed APK for Android 9 and newer |

**Windows 1.1.2 requires manual installation.** The files have no Authenticode signature and may display an unknown publisher warning. Verify the SHA-256 manifest and GitHub build provenance before running them. The desktop updater ignores prereleases. If you already installed a trial with the same version number, use the official release download to upgrade manually.

The default public API uses HTTP. Prefer your own synchronized local node or a trusted HTTPS endpoint. The 1.1.2 desktop builds exclude the experimental Agent mainnet pilot. For ordinary payments use L1. The [Fast Pay Hub operator package](docs/HUB-OPERATOR.md) includes its own DB1 node. Only explicitly allowlisted users who accept a trusted operator can participate. Cooperative closing requires the operator, and funds can remain locked if it disappears.

## Desktop 1.1

The **Full Node** screen manages a local Hacash node, with optional startup, mainnet checks, sync progress, peer count and disk usage. Choose **Light** for a wallet-only installation or **Full** to include the verified Hacash 1.4.1 executable. The default connection remains unchanged until you explicitly select a node.

**HUSD** is HACD Labs Bridged USD, [mainnet asset #1027](https://explorer.hacash.org/asset/1027). Desktop and Android 1.1 support six decimal places, address QR codes and L1 transfers. History can scan recent blocks for incoming and outgoing transfer actions. It is not a full account index. Network fees are paid in HAC. The wallet does not operate a bridge or assume a USD exchange rate.

Desktop 1.1.2 adds optional in-app notices for a balance increase and local node synchronization. A balance increase alone cannot confirm a payment. Use History and independently verify the transaction before relying on it.

See [Windows builds and verification](docs/desktop-1.1.md) for the two pinned source trees, offline checks and known limits. The legacy development instructions below describe the older SDK and development stack.

## Security model

| Layer | Technology |
|-------|------------|
| Vault encryption | Argon2id profile KDF + AES-256-GCM v2 (AAD-bound metadata) |
| Unlock speed | Balanced: m=32K,t=2 (~2× faster than legacy); Paranoid: m=128K,t=4 |
| Brute-force guard | Exponential unlock backoff (1s → 5min cap) |
| I/O | Atomic secure writes (0o600), in-memory vault cache, 12s balance cache |
| Key handling | Local sign only - private key never sent to node API |
| Memory | `zeroize` on decrypted secrets |
| Auto-lock | Configurable timeout (balanced 180s / paranoid 60s) |
| WebAuthn | YubiKey / Windows Hello - challenge, rpIdHash, ES256 signature verify |
| Native biometric | Windows Hello `UserConsentVerifier` - OS-bound 2FA (not spoofable from UI) |
| Hardware modes | Software · WebAuthn-gate (all signs) · Watch-only (Sparrow-style) |
| Memory lock | `mlock` / `VirtualLock` on passphrase during KDF |
| HIP-23 | Pre-sign checks for L1 + Type 4 quantum sends; Type3 validators (Advanced tab) |
| Air-gap QR | L1 and Type 4 quantum flows - unsigned QR → offline sign → broadcast |
| Privacy | Hide balances/addresses, screen blur, optional history, clipboard clear |

## Architecture

```
React UI (Tauri WebView)
    ↓ invoke
Rust Tauri shell
    ↓
hacash-wallet-core
  ├── vault (encrypted storage, import/backup/passphrase change)
  ├── account + protocol signing
  ├── quantum (PQC/hybrid keystore v3, encrypted vault, Type 4 send/preflight)
  ├── node client (balance, build, submit)
  ├── payment router (L2 hub → L1 fallback)
  ├── channel (L1 open/close)
  ├── l2_hub (Hub API v1 client)
  ├── bills (L2 settlement proof backup)
  ├── history (local tx log)
  ├── hip23 (pre-sign validation)
  ├── webauthn (ceremony coordinator)
  └── settings (persisted preferences)
```

Quantum IPC lives in `apps/desktop/src-tauri/src/commands.rs` (additive; legacy commands stay in `lib.rs`).

## Development

### Prerequisites

- Rust stable
- Yarn
- [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) (Windows: WebView2, VS Build Tools)
- `hacash-fullnodedev` cloned as sibling: `../hacash-fullnodedev` (PQC branch required)

```bash
git clone --branch feature/pqc-phases-1-3 https://github.com/Moskyera/fullnodedev.git ../hacash-fullnodedev
```

### Run

**Windows (recommended):** double-click `scripts/START-DEV-STACK.bat` - opens three separate terminals (fullnode → poworker → wallet). Requires `hacash-fullnodedev` built at `../hacash-fullnodedev/target/debug` with `hacash.config.ini` and `poworker.config.ini` in that folder. Keep all windows open.

**Manual:**

```bash
cd apps/desktop
yarn install
yarn tauri dev
```

Also run `hacash.exe` and `poworker.exe` from the fullnode `target/debug` directory in **separate** terminals (do not pipe or background them).

### Test core

```bash
cargo test -p hacash-wallet-core --lib
cargo test -p hacash-wallet-core audit_quantum_
```

### Security audit gates (enterprise-style)

```bash
cargo test -p hacash-wallet-core audit_ -- --test-threads=1
cargo test -p hacash-wallet-core prop_
```

### Stress gates (volume / lifecycle; Argon2-heavy, run serially)

```bash
cargo test -p hacash-wallet-core stress_ -- --test-threads=1
```

### Tier-0 elite adversarial gates (hardest tier; session-bound 2FA, mutation matrix, fuzz)

```bash
cargo test -p hacash-wallet-core tier0_ -- --test-threads=1
```

See `../hacash-wallet-integration/AUDIT.md` for threat model, STRIDE, requirements traceability, stress matrix, and tier-0 elite gates (35 + 256 proptest cases).

### Integration tests (separate repo, per maintainer guidance)

```bash
cd ../hacash-wallet-integration
cargo test
```

## Features (v0.4 - quantum)

- [x] PQC account (v6, ML-DSA) - create / import / export keystore v3
- [x] Hybrid account (v7, ML-DSA + secp256k1) - optional legacy secp link
- [x] Keystore v3 modal - paste JSON, password verify on export
- [x] Encrypted quantum keystore at rest (`quantum.keystore.enc`, vault-derived key)
- [x] Type 4 on-chain send for **PQC and Hybrid** (dynamic fee via node `/query/fee/average`, ~0.004 HAC) via local PQC fullnode
- [x] Preflight checks, quantum balance, node health panel, funding wizard
- [x] Type 4 air-gap prepare / sign / broadcast (in addition to legacy L1 air-gap QR)
- [x] Quantum tab UI - address badges (PQC / Hybrid), WebAuthn gate on send when enabled
- [x] Settings - `quantum_mode`, `active_account` metadata (address, kind, version)
- [x] Quantum unit + audit smoke tests; E2E in `hacash-wallet-integration`

Requires sibling `hacash-fullnodedev` on branch `feature/pqc-phases-1-3` (PQC/Hybrid + Type 4).

| Account kind | Version | Type 4 signing | When to use |
|--------------|---------|----------------|-------------|
| PQC (`pqckey`) | v6 | ML-DSA-65 only | Pure post-quantum identity |
| Hybrid (`hybrid`) | v7 | secp256k1 + ML-DSA | Legacy-linked or dual-alg setups |

### Quantum quickstart

1. Unlock legacy wallet → **Quantum** tab → enable Quantum Mode.
2. **Create PQC (v6)** or **Create Hybrid (v7)** (keystore password ≥ 8 chars).
3. **Fund:** legacy **Send** tab → Type 1 HAC **to** the quantum address shown in Quantum tab.
4. **Send Type 4:** Quantum tab → enter recipient, amount, keystore password → Sign & Send.
5. **Backup:** Keystore v3… → export before switching accounts.

Notes:

- Legacy **Send** spends from the main wallet address only - not from quantum balance.
- One active quantum keystore at a time; **Create** replaces the stored keystore (export first).
- PQC Type 4 uses ML-DSA only; Hybrid adds secp256k1 binding (recommended when migrating from legacy keys).
- Live Type 4 on-chain requires a funded quantum address and a running PQC fullnode (`http://127.0.0.1:8080` or your node URL).

## Features (v0.3)

- [x] Create / import / unlock wallet
- [x] Encrypted backup export + passphrase change
- [x] L1 balance, send with HIP-23 preview
- [x] L2 hub config, health check, channel open/close
- [x] WebAuthn register + auth (ES256 when public key stored)
- [x] Security profiles (balanced / paranoid) persisted
- [x] Tx history, L2 bill list
- [x] HIP-23 Advanced pattern validator (universal, P2, P3)
- [x] Air-gapped QR L1 send (coordinator + offline signer)
- [x] Privacy controls (masking, screen privacy, history opt-out)
- [x] Watch-only, hardware signing modes, native Windows Hello
- [x] Audit + stress + tier-0 adversarial test suites
- [x] L2 off-chain wire + hub/wallet co-sign (reference CSP in `l2-fast-pay-hub`)
- [x] Bill export / dispute UI (Fast Pay tab)
- [x] CSP operator docs (`docs/HUB-OPERATOR.md`)
- [ ] Public CSP network + liquidity
- [x] Mobile Phase 1 (`apps/mobile/` + `wallet-tauri-common` - balance, history, bills)
- [ ] Mobile Phase 2 (send + Fast Pay on device)

## Community operation

**HPAY Wallet** (formerly Hacash Wallet) is intended for **community operation** (releases, hub operators, node runners). See [`docs/COMMUNITY-HANDOFF.md`](docs/COMMUNITY-HANDOFF.md).

A separate **Hacash Quantum Wallet** (PQ-first fork) is planned for later - design only for now:

- Full design: [`docs/hacash-quantum-wallet-design.md`](docs/hacash-quantum-wallet-design.md)
- Summary: [`docs/hacash-quantum-wallet-design-summary.md`](docs/hacash-quantum-wallet-design-summary.md)

## Repository layout (jojoin model)

| Repo | Contents |
|------|----------|
| `Moskyera/hacash-wallet` | App + core + unit tests only |
| `hacash-wallet-integration` | E2E / integration tests |
| `hacash/doc` | Normative wallet/HIP docs (separate PR) |

Do not bulk docs or integration tests into `hacash/fullnodedev`.
