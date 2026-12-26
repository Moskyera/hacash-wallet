#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077

if (( EUID == 0 )); then
  echo "Run the node as a dedicated unprivileged user." >&2
  exit 1
fi
cd -P -- "$(dirname -- "$0")"
if [[ ! -x ./hpay-db1-node || ! -f ./hpay-db1.ini || -L ./hpay-db1.ini || -L ./hpay_hub_mainnet_db1 ]]; then
  echo "Check the extracted node, configuration and dedicated data directory." >&2
  exit 1
fi
if ! python3 -I -B ./preflight.py config; then
  exit 1
fi

echo "Starting the HPAY operator node on 127.0.0.1:8080. Keep it running."
echo "Check sync from another terminal with python3 -I -B ./preflight.py probe"
unset HACASH_DATA_DIR
exec /usr/bin/env -i PATH=/usr/bin:/bin HACASH_DB_SYNC=1 ./hpay-db1-node ./hpay-db1.ini
