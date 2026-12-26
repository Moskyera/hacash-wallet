"""Validate a loopback capability or health response. Never handle a signing key."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import sys
import time

BLOCK_ONE = "001e231cb03f9938d54f04407797b8188f0375eb10f0bcb426dccae87dcadb56"
LIMIT = 1024 * 1024
INSTANCE = "5a310ec0f487a37156a182c67778495f66e5c7502f9871829edc790023b123cf"
CONFIG_HASH = "6503cb8030a17e127afd03d796f9582c2e80cf95f5a6c22e1ebbfd56e132408a"


def check_config(directory):
    # Pin the packaged INI so an old or edited data path cannot open a different DB.
    config = directory / "hpay-db1.ini"
    data = directory / "hpay_hub_mainnet_db1"
    if (config.is_symlink() or data.is_symlink() or (data / "state_v8").exists()
            or hashlib.sha256(config.read_bytes().replace(b"\r\n", b"\n")).hexdigest() != CONFIG_HASH):
        raise ValueError("Restore the packaged hpay-db1.ini and its dedicated DB1 directory.")


def check_policy(env):
    if env.get("HACASH_HUB_DEPLOYMENT_PROFILE") != "mainnet-bounded-pilot":
        raise ValueError("This service requires an explicit mainnet-bounded-pilot profile.")
    users = env.get("HACASH_HUB_MAINNET_ALLOWED_USERS", "").split(",")
    if any(not re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{30,40}", user) for user in users):
        raise ValueError("A valid pilot allowlist is required.")
    minimum = 100000
    for kind, maximum in (("PAYMENT", 100000000), ("CHANNEL_FUNDING", 1000000000),
                          ("AGGREGATE_TVL", 10000000000)):
        cap = env.get(f"HACASH_HUB_MAINNET_MAX_{kind}_HAC_ZHU", "")
        if not re.fullmatch(r"[1-9][0-9]{0,10}", cap) or not minimum <= int(cap) <= maximum:
            raise ValueError(f"Check the {kind} pilot limit in Zhu.")
        minimum = int(cap)


def probe():
    token = os.environ.get("HACASH_NODE_API_TOKEN", "")
    if token and not re.fullmatch(r"[A-Za-z0-9._~-]{16,256}", token):
        raise ValueError("Invalid node token format.")
    client = http.client.HTTPConnection("127.0.0.1", 8080, timeout=8)
    try:
        client.request("GET", "/query/capabilities", headers={"x-api-token": token} if token else {})
        response = client.getresponse()
        if response.status != 200:
            raise ValueError("The local node did not return capabilities. Check START-NODE.sh.")
        return response.read(LIMIT + 1)
    finally:
        client.close()


def validate(status, check, now):
    if not isinstance(status, dict):
        raise ValueError("Unexpected JSON response.")
    if check == "health":
        if status.get("ok") is not True:
            raise ValueError("Hub did not report a healthy state.")
        return
    if check != "node":
        raise ValueError("Expected node or health.")
    chain, network, sync, node, api = (status.get(k) for k in ("chain", "network", "sync", "node", "api"))
    if (type(status.get("ret")) is not int or status["ret"] != 0
            or type(status.get("api_version")) is not int or status["api_version"] != 1
            or not all(isinstance(obj, dict) for obj in (chain, network, sync, node, api))
            or type(node.get("database_version")) is not int or node["database_version"] != 1
            or api.get("transaction_submit_bound") is not True):
        raise ValueError("Use the supplied HPAY DB1 operator node with bound transaction submission.")
    if (type(chain.get("id")) is not int or chain["id"] != 0
            or network.get("kind") != "mainnet" or network.get("node_profile_id") != "hacash-mainnet"
            or network.get("instance_id") != INSTANCE
            or type(network.get("transaction_format_version")) is not int
            or network["transaction_format_version"] != 2
            or chain.get("mainnet") is not True or network.get("block_1_hash") != BLOCK_ONE):
        raise ValueError("Wait for block one and check Hacash mainnet identity.")
    tip = sync.get("tip_timestamp_unix")
    if (type(chain.get("height")) is not int or not 765432 <= chain["height"] < 2**64 - 1
            or type(chain.get("next_height")) is not int or chain["next_height"] != chain["height"] + 1
            or type(sync.get("max_tip_age_seconds")) is not int or sync["max_tip_age_seconds"] != 3600
            or type(tip) is not int or not now - 3600 <= tip <= now + 60
            or sync.get("inhibited") is not False
            or sync.get("fresh") is not True or network.get("transaction_ready") is not True):
        raise ValueError("Wait for a synchronized, transaction-ready node. Check the system clock.")
    peers = status.get("peers")
    if (not isinstance(peers, dict) or peers.get("measured") is not True
            or type(peers.get("total")) is not int or peers["total"] < 1):
        raise ValueError("Check P2P connectivity. A measured, connected peer is required.")


if __name__ == "__main__":
    try:
        mode = sys.argv[1]
        if mode == "service":
            check_policy(os.environ)
            mode = "probe"
        if mode == "config":
            check_config(Path(__file__).resolve().parent)
            sys.exit(0)
        raw = probe() if mode == "probe" else sys.stdin.buffer.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError("Node response too large.")
        validate(json.loads(raw), "node" if mode == "probe" else mode, int(time.time()))
        if mode == "probe":
            print("Local HPAY DB1 mainnet node is ready. Check Hub readiness separately.")
    except (OSError, http.client.HTTPException):
        print("Preflight failed. Check package files and the node on 127.0.0.1:8080.", file=sys.stderr)
        sys.exit(1)
    except (ValueError, KeyError, TypeError, IndexError, RecursionError) as err:
        print("Preflight failed.", str(err), file=sys.stderr)
        sys.exit(1)
