"""Start the release DB1 process with an isolated empty database. No real peers."""
import configparser
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

PACKAGE = Path(__file__).resolve().parents[1]
INSTANCE = "5a310ec0f487a37156a182c67778495f66e5c7502f9871829edc790023b123cf"


def smoke(exe, vectors):
    if not __debug__:
        raise RuntimeError("Run checks without optimization")
    config = configparser.ConfigParser(interpolation=None)
    config.read(PACKAGE / "hpay-db1.ini", encoding="ascii")
    assert config["engine"]["data_dir"] == "./hpay_hub_mainnet_db1"
    assert config["server"]["listen_ip"] == "127.0.0.1"
    assert config["p2p"]["listen_port"] == "0"
    assert not config["p2p"].getboolean("accept_nodes")
    assert not config["engine"].getboolean("fast_sync")
    config["p2p"].update(boot_nodes="127.0.0.1:1", find_nodes="false", use_stable_nodes="false")
    wire = vectors.read_text(encoding="ascii").splitlines()[1].split()[1]
    with tempfile.TemporaryDirectory() as tmp:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        config["server"]["listen_port"] = str(port)
        with (Path(tmp) / "offline.ini").open("w", encoding="ascii") as f:
            config.write(f)

        def request(path, data=None):
            client = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            try:
                client.request("POST" if data else "GET", path, data)
                response = client.getresponse()
                assert response.status == 200
                return json.load(response)
            finally:
                client.close()

        env = {k: v for k, v in os.environ.items() if k.upper() in
               {"SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATH", "LD_LIBRARY_PATH"}}
        env["HACASH_DB_SYNC"] = "1"
        local = shutil.copy2(exe, Path(tmp) / exe.name)
        with subprocess.Popen([str(local), "offline.ini"], cwd=tmp, env=env) as proc:
            try:
                for _ in range(120):
                    if proc.poll() is not None:
                        raise RuntimeError("DB1 stopped before HTTP was ready")
                    try:
                        status = request("/status")
                        break
                    except OSError:
                        time.sleep(0.25)
                else:
                    raise RuntimeError("DB1 not responding")
                assert status["chain_id"] == status["height"] == status["peers"] == 0
                caps = request("/query/capabilities")
                assert caps["node"]["database_version"] == 1
                assert caps["api"]["transaction_submit_bound"] is True
                assert caps["network"]["transaction_ready"] is False
                assert caps["network"]["instance_id"] is None
                assert caps["peers"] == {"total": 0, "measured": True}
                for chain, network, expected in [
                    (1, INSTANCE, "HPAY chain_id mismatch"),
                    (0, "f" * 64, "HPAY network_instance_id mismatch"),
                    (0, INSTANCE, "HPAY mainnet not ready"),
                ]:
                    result = request("/submit/transaction/hpay-bound?hexbody=true"
                                     f"&chain_id={chain}&network_instance_id={network}", wire)
                    assert result["ret"] == 1 and result["err"] == expected, result
                print("Fresh DB1 rejected wrong chain, wrong instance and premature admission")
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=15)


if __name__ == "__main__":
    src = Path(sys.argv[1]).resolve()
    exe = "hpay-db1-node.exe" if os.name == "nt" else "hpay-db1-node"
    smoke(src / "target/release" / exe, src / "simcore/tests/hpay-vectors.txt")
