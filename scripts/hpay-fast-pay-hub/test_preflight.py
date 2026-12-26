import configparser
from pathlib import Path
import unittest
from unittest.mock import patch

from preflight import BLOCK_ONE, INSTANCE, LIMIT, check_config, check_policy, probe, validate

HERE = Path(__file__).resolve().parent


class NodeCheck(unittest.TestCase):
    def setUp(self):
        self.data = {"ret": 0, "api_version": 1, "api": {"transaction_submit_bound": True},
                     "node": {"database_version": 1},
                     "chain": {"id": 0, "mainnet": True, "height": 805000, "next_height": 805001},
                     "network": {"block_1_hash": BLOCK_ONE, "transaction_ready": True, "kind": "mainnet",
                                 "instance_id": INSTANCE, "node_profile_id": "hacash-mainnet",
                                 "transaction_format_version": 2},
                     "sync": {"fresh": True, "tip_timestamp_unix": 9999,
                              "max_tip_age_seconds": 3600, "inhibited": False},
                     "peers": {"measured": True, "total": 2}}

    def test_require_ready_mainnet(self):
        validate(self.data, "node", 10000)
        for group, key, value in [("network", "block_1_hash", "wrong"),
                                  ("network", "kind", "testnet"), ("network", "instance_id", "wrong"),
                                  ("network", "transaction_format_version", 1),
                                  ("node", "database_version", 8), ("node", "database_version", True),
                                  ("api", "transaction_submit_bound", 1), ("api", "transaction_submit_bound", False),
                                  ("chain", "next_height", 805005),
                                  ("chain", "id", 1), ("chain", "id", False),
                                  ("network", "transaction_ready", False),
                                  ("sync", "max_tip_age_seconds", 7200), ("sync", "inhibited", True),
                                  ("sync", "fresh", "true"), ("peers", "measured", False),
                                  ("sync", "tip_timestamp_unix", 1),
                                  ("sync", "tip_timestamp_unix", 10100),
                                  ("peers", "total", 0), ("peers", "total", True)]:
            with self.subTest(key=key):
                bad = dict(self.data)
                bad[group] = dict(self.data[group], **{key: value})
                with self.assertRaises(ValueError):
                    validate(bad, "node", 10000)

    def test_require_complete_response(self):
        for key in self.data:
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate({k: v for k, v in self.data.items() if k != key}, "node", 10000)
        self.data["chain"].update(height=765431, next_height=765432)
        with self.assertRaises(ValueError):
            validate(self.data, "node", 10000)

    @patch.dict("os.environ", {"HACASH_NODE_API_TOKEN": ""})
    @patch("preflight.http.client.HTTPConnection")
    def test_local_probe_no_redirects(self, connection):
        client = connection.return_value
        response = client.getresponse.return_value
        response.status = 302
        with self.assertRaises(ValueError):
            probe()
        connection.assert_called_once_with("127.0.0.1", 8080, timeout=8)
        client.request.assert_called_once_with("GET", "/query/capabilities", headers={})
        client.close.assert_called_once()
        response.status = 200
        probe()
        response.read.assert_called_once_with(LIMIT + 1)

    def test_require_bounded_profile(self):
        env = {"HACASH_HUB_DEPLOYMENT_PROFILE": "mainnet-bounded-pilot",
               "HACASH_HUB_MAINNET_ALLOWED_USERS": "1" * 34,
               "HACASH_HUB_MAINNET_MAX_PAYMENT_HAC_ZHU": "100000",
               "HACASH_HUB_MAINNET_MAX_CHANNEL_FUNDING_HAC_ZHU": "200000",
               "HACASH_HUB_MAINNET_MAX_AGGREGATE_TVL_HAC_ZHU": "300000"}
        check_policy(env)
        for key in env:
            with self.subTest(key=key), self.assertRaises(ValueError):
                check_policy({k: v for k, v in env.items() if k != key})
        for key, value in zip(env, ["development", " a,", "100000001", "99999", "10000000001"]):
            with self.subTest(key=key), self.assertRaises(ValueError):
                check_policy({**env, key: value})

    def test_operator_configuration(self):
        check_config(HERE)
        config = configparser.ConfigParser()
        config.read(HERE / "hpay-db1.ini")
        self.assertEqual(config["engine"]["data_dir"], "./hpay_hub_mainnet_db1")
        self.assertFalse(config.getboolean("engine", "fast_sync"))
        self.assertEqual(config.getint("mint", "chain_id"), 0)
        self.assertFalse(config.getboolean("p2p", "accept_nodes"))
        self.assertEqual(config.getint("p2p", "listen_port"), 0)
        self.assertEqual(config["server"]["listen_ip"], "127.0.0.1")
        self.assertEqual(config.getint("server", "listen_port"), 8080)
        self.assertTrue(config.getboolean("server", "enable"))
        self.assertFalse(config.getboolean("server", "debug_routes"))
        for section in ("miner", "diamond_miner"):
            self.assertFalse(config.getboolean(section, "enable"))

    def test_launch_guards(self):
        node = (HERE / "START-NODE.sh").read_text()
        self.assertIn("unset HACASH_DATA_DIR", node)
        self.assertIn("HACASH_DB_SYNC=1 ./hpay-db1-node ./hpay-db1.ini", node)
        self.assertLess(node.index("preflight.py config"), node.index("exec /usr/bin/env -i"))
        installer = (HERE / "install.sh").read_text()
        self.assertLess(installer.index('preflight.py" probe'), installer.index("Dedicated Hub private key"))
        self.assertLess(installer.index('[[ -e "$CONFIG_DIR"'), installer.index("openssl rand"))
        unit = (HERE / "hpay-fast-pay-hub.service").read_text()
        self.assertLess(unit.index("preflight.py service"), unit.index("ExecStart="))
        self.assertIn("WorkingDirectory=/var/lib/hpay-fast-pay-hub", unit)
        self.assertIn("--state-file /var/lib/hpay-fast-pay-hub/hub-state.json", unit)

    def test_health_is_boolean(self):
        validate({"ok": True}, "health", 10000)
        for invalid in [None, {}, {"ok": 1}, {"ok": False}, {"ok": "true"}]:
            with self.assertRaises(ValueError):
                validate(invalid, "health", 10000)


if __name__ == "__main__":
    unittest.main()
