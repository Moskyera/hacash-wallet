# HPAY Fast Pay Hub for Linux x64

This package contains a dedicated Hacash mainnet DB1 operator node and a separate Hub service. The Hub supports a **bounded, trusted pilot**. Channel closing requires Hub cooperation. Loss of the Hub can lock funds. A Hub confirmation records coordinated L2 state, with no unilateral L1 exit on this rail. Wallet participation requires explicit consent.

Before running either program, verify the release archive against the published SHA-256 manifest and GitHub build provenance. Use a private machine with systemd, Bash, Python 3, OpenSSL and curl. Keep both ports private.

| Service | Local endpoint | Persistent data |
| --- | --- | --- |
| HPAY operator node | `127.0.0.1:8080` | `hpay_hub_mainnet_db1/` inside its permanent node directory |
| Fast Pay Hub | `127.0.0.1:8790` | `/var/lib/hpay-fast-pay-hub/` and `/etc/hpay-fast-pay-hub/` |

## 1. Start the operator node

Use an unprivileged account and an empty, private, permanent directory for the node. Keep `START-NODE.sh`, `hpay-db1-node`, `hpay-db1.ini` and `preflight.py` together. Never share a database with a miner, wallet or older node. Leave the packaged INI unchanged. Stop any other program using port 8080 before starting.

```bash
chmod +x START-NODE.sh hpay-db1-node
./START-NODE.sh
```

Leave the node running. It syncs with outbound peers, full validation, synchronous database writes and mining disabled. The API binds only to loopback. A first sync can take time. In a second terminal in the node directory, check progress with

```bash
python3 -I -B ./preflight.py probe
```

Wait for the ready message. The probe checks `/query/capabilities`, DB1, mainnet block one and network identity, consecutive heights, a recent tip, at least one measured peer, transaction readiness and bound submission. If blocked, check your clock, outbound connectivity and port 8080. The regular wallet and mining nodes lack the required operator API.

After reboot, start the node again from the same directory. To supervise it independently with systemd, use the unprivileged node account, an absolute `WorkingDirectory` pointing at that directory and the absolute path to `START-NODE.sh` for `ExecStart`. The Hub service runs a separate preflight on each start and retries while the node is unavailable.

## 2. Install the Hub once

Use a separate verified copy of the release, writable only by the administrator. Run these commands from that copy on the same host.

```bash
chmod +x install.sh fast-pay-hub
sudo ./install.sh
```

Prepare a dedicated, low-balance Hub address, at least one allowlisted pilot address and the desired caps. Leave the optional node token blank for the supplied node. The installer checks the node before asking for the signing key. It generates independent journal and state keys, creates the unprivileged `hpayhub` service and selects `mainnet-bounded-pilot`. It refuses to overwrite an existing installation.

One HAC equals 100,000,000 Zhu. Maximums are 1 HAC per payment, 10 HAC for a newly funded channel and 100 HAC aggregate active or reserved value. Choose smaller limits for an initial trial. The payment cap must be at least 100,000 Zhu, the channel cap must cover it, and the aggregate cap must cover the channel cap. Wallet fees are zero.

## 3. Check readiness before accepting traffic

```bash
sudo systemctl status hpay-fast-pay-hub
curl --noproxy '*' http://127.0.0.1:8790/v1/health
curl --noproxy '*' http://127.0.0.1:8790/v1/readiness/mainnet
```

Health confirms the process is responding. Keep traffic off until `payments_enabled` is true and the signer, authenticated storage, node, allowlist and caps are ready. Investigate failed checks before proceeding. No external rollback witness is configured by default. The separate trustless `mainnet-pilot` profile remains blocked pending an independent anchor and a unilateral L1 dispute path.

Publish only the Hub through an HTTPS reverse proxy. Keep ports 8080 and 8790 private. Forwarded IP headers are ignored by default. If you set `HACASH_HUB_TRUSTED_PROXY_IP`, use the proxy's exact socket IP and have it overwrite one `X-Real-IP` header.

## Upgrade without replacing keys or state

1. Drain traffic. Stop the Hub with `sudo systemctl stop hpay-fast-pay-hub`, then stop the node cleanly.
2. Secure offline backups of `/etc/hpay-fast-pay-hub/` and `/var/lib/hpay-fast-pay-hub/` together. Protect `hub.env`, the signer and storage keys. Keep the node data in place. Never restore an older signing state over newer channel activity.
3. Verify the new release. Replace only the node program, launcher, INI and matching `preflight.py` in the permanent node directory. Preserve `hpay_hub_mainnet_db1/` and leave any unrelated databases alone.
4. From the separate administrator copy, update the Hub program, checks and unit only. Preserve existing configuration, service account, state, journal and any witness settings. Review earlier customizations before replacing a service unit. Do not rerun `install.sh`.

```bash
sudo install -o root -g root -m 0755 fast-pay-hub /opt/hpay-fast-pay-hub/
sudo install -o root -g root -m 0644 preflight.py README.md /opt/hpay-fast-pay-hub/
sudo install -o root -g root -m 0644 hpay-fast-pay-hub.service /etc/systemd/system/
sudo systemctl daemon-reload
```

5. Start the node as its original user and wait for the probe to pass. Confirm the bounded profile, caps and allowlist are present in the protected environment file. Start `sudo systemctl start hpay-fast-pay-hub`, then repeat both checks before resuming traffic. Keep backups private and confirm recovery procedures before admitting funds.
