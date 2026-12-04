"""v2 test vectors (draft format, not served yet). Skipped unless SEALVERIFY_V2=1.

fixtures/v2/ is copied from the draft v2 spec's vectors: a fictional log, a genesis over
the 42 public v1 hashes of 2026-12-04, and two daily roots. When v2 ships these become
the chain checks in verify.CHECKS[2].
"""

import hashlib
import json
import os
import pathlib
import unittest

from sealverify.jcs import canonicalize
from sealverify.v2 import check_chain, merkle_root, record_hash, verify_inclusion

V2 = pathlib.Path(__file__).resolve().parent / "fixtures" / "v2"


def load(name):
    return json.loads((V2 / name).read_text(encoding="utf-8"))


@unittest.skipUnless(os.environ.get("SEALVERIFY_V2") == "1", "v2 is a draft; set SEALVERIFY_V2=1")
class V2VectorTests(unittest.TestCase):
    def test_log_records_hash_and_chain(self):
        records = load("log.json")["records"]
        for entry in records:
            self.assertEqual(canonicalize(entry["object"]), entry["canonical"], entry["name"])
            self.assertEqual(hashlib.sha256(entry["canonical"].encode("utf-8")).hexdigest(), entry["sha256"])
            self.assertEqual(record_hash(entry["object"]), entry["sha256"])
        self.assertEqual(check_chain([entry["object"] for entry in records]), [])

    def test_genesis_root_over_sorted_v1_hashes(self):
        genesis = load("genesis.json")
        leaves = sorted(genesis["v1_hashes"])
        self.assertEqual(leaves, genesis["leaves"])
        self.assertEqual(merkle_root(leaves), genesis["object"]["v1_root"])
        self.assertEqual(record_hash(genesis["object"]), genesis["sha256"])
        inc = genesis["inclusion"]
        self.assertTrue(verify_inclusion(inc["hash"], inc["index"], inc["count"], inc["proof"], inc["root"]))
        self.assertFalse(verify_inclusion(inc["hash"], inc["index"] + 1, inc["count"], inc["proof"], inc["root"]))

    def test_daily_roots(self):
        data = load("daily-root.json")
        prev = None
        for root in data["roots"]:
            obj = root["object"]
            self.assertEqual(merkle_root(root["leaves"]), obj["root"])
            self.assertEqual(obj["count"], len(root["leaves"]))
            self.assertEqual(obj["prev_root"], prev)
            self.assertEqual(record_hash(obj), root["sha256"])
            prev = root["sha256"]
        inc = data["inclusion"]
        self.assertTrue(verify_inclusion(inc["hash"], inc["index"], inc["count"], inc["proof"], inc["root"]))

    def test_tampered_chain_is_caught(self):
        objects = [entry["object"] for entry in load("log.json")["records"]]
        objects[2] = dict(objects[2], probability=0.99) if "probability" in objects[2] else dict(objects[2], v=3)
        self.assertTrue(check_chain(objects))


if __name__ == "__main__":
    unittest.main()
