import unittest

from preflight import BLOCK_ONE, validate


class NodeCheck(unittest.TestCase):
    def setUp(self):
        self.data = {"ret": 0, "chain": {"id": 0, "mainnet": True, "height": 805000},
                     "network": {"block_1_hash": BLOCK_ONE, "transaction_ready": True},
                     "sync": {"fresh": True, "tip_timestamp_unix": 9999},
                     "peers": {"measured": True, "total": 2}}

    def test_require_ready_mainnet(self):
        validate(self.data, "node", 10000)
        for group, key, value in [("network", "block_1_hash", "wrong"),
                                  ("chain", "id", 1), ("chain", "id", False),
                                  ("network", "transaction_ready", False),
                                  ("sync", "tip_timestamp_unix", 1),
                                  ("sync", "tip_timestamp_unix", 10100),
                                  ("peers", "total", 0), ("peers", "total", True)]:
            with self.subTest(key=key):
                bad = dict(self.data)
                bad[group] = dict(self.data[group], **{key: value})
                with self.assertRaises(ValueError):
                    validate(bad, "node", 10000)

    def test_health_is_boolean(self):
        validate({"ok": True}, "health", 10000)
        for invalid in [None, {}, {"ok": 1}, {"ok": False}, {"ok": "true"}]:
            with self.assertRaises(ValueError):
                validate(invalid, "health", 10000)


if __name__ == "__main__":
    unittest.main()
