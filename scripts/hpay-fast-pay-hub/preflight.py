"""Validate a loopback capability or health response. Never handle a signing key."""
import json
import sys
import time

BLOCK_ONE = "001e231cb03f9938d54f04407797b8188f0375eb10f0bcb426dccae87dcadb56"
LIMIT = 1024 * 1024


def validate(status, check, now):
    if not isinstance(status, dict):
        raise ValueError("Unexpected JSON response.")
    if check == "health":
        if status.get("ok") is not True:
            raise ValueError("Hub did not report a healthy state.")
        return
    if check != "node":
        raise ValueError("Expected node or health.")
    chain, network, sync = (status.get(k) for k in ("chain", "network", "sync"))
    if (type(status.get("ret")) is not int or status["ret"] != 0
            or not all(isinstance(obj, dict) for obj in (chain, network, sync))):
        raise ValueError("Use the HPAY-compatible operator node with /query/capabilities.")
    if (type(chain.get("id")) is not int or chain["id"] != 0
            or chain.get("mainnet") is not True or network.get("block_1_hash") != BLOCK_ONE):
        raise ValueError("Hacash mainnet block one is absent or does not match.")
    tip = sync.get("tip_timestamp_unix")
    if (type(chain.get("height")) is not int or chain["height"] < 1
            or type(tip) is not int or not now - 3600 <= tip <= now + 60
            or sync.get("fresh") is not True or network.get("transaction_ready") is not True):
        raise ValueError("Wait for a synchronized, transaction-ready node. Check the system clock.")
    peers = status.get("peers")
    if peers is not None:
        if (not isinstance(peers, dict) or peers.get("measured") is not True
                or type(peers.get("total")) is not int or peers["total"] < 1):
            raise ValueError("Check P2P connectivity. A connected peer is required.")
    else:
        print("Peer count unavailable on this node. Check connectivity independently.", file=sys.stderr)


if __name__ == "__main__":
    try:
        raw = sys.stdin.buffer.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError("Node response too large.")
        validate(json.loads(raw), sys.argv[1], int(time.time()))
    except (ValueError, KeyError, TypeError, IndexError, RecursionError) as err:
        print("Preflight failed.", str(err), file=sys.stderr)
        sys.exit(1)
