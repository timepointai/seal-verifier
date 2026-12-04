"""Offline checks against fixtures.

- feed-2026-12-04.json: the public seal list as served on 2026-12-04 (no preimages yet).
- proofs/: the served .ots proofs of seal_4d9bbdb9f959 (in Bitcoin block 972200) and
  seal_7f3a71c80c85 (pending at capture).
- synthetic-seal-with-preimage.json: the served seal_4d9bbdb9f959 record with `preimage`
  filled in: the RFC 8785 canonical JSON of the forecast object that was sealed.
- block-972200.json: that block's hash and 80-byte header.

Set SEALVERIFY_NETWORK_TESTS=1 to also check one seal against the live feed.
"""

import copy
import hashlib
import io
import json
import os
import pathlib
import unittest

from sealverify import cli
from sealverify.bitcoin import BlockHeader, ExplorerHeaders, FixedHeaders
from sealverify.feed import Feed, NotFound
from sealverify.proofs import Context
from sealverify.verify import FAIL, PASS, PENDING, SKIPPED, UNAVAILABLE, verify_record

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
SETTLED = "seal_4d9bbdb9f959"
PENDING_SEAL = "seal_7f3a71c80c85"


def load(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


FEED = load("feed-2026-12-04.json")
SYNTHETIC = load("synthetic-seal-with-preimage.json")
BLOCK = load("block-972200.json")


class FakeFeed:
    def __init__(self, items, proofs=None):
        self.items = {item["id"]: item for item in items}
        self.order = [item["id"] for item in items]
        self.proofs = proofs if proofs is not None else {}

    def seals(self):
        return [self.items[i] for i in self.order]

    def seal(self, seal_id):
        if seal_id not in self.items:
            raise NotFound(seal_id)
        return self.items[seal_id]

    def get_bytes(self, path):
        name = path.rsplit("/", 1)[-1]
        seal_id = path.split("/seals/", 1)[1].split("/", 1)[0]
        key = f"{seal_id}.{name}"
        if key in self.proofs:
            return self.proofs[key]
        file = FIXTURES / "proofs" / key
        if file.exists():
            return file.read_bytes()
        raise NotFound(path)


def live_record(seal_id):
    return copy.deepcopy(next(item for item in FEED["items"] if item["id"] == seal_id))


def ctx_for(items, headers="fixed", proofs=None):
    if headers == "fixed":
        headers = FixedHeaders({BLOCK["height"]: BLOCK["header"]})
    return Context(FakeFeed(items, proofs), headers=headers)


def statuses(report):
    return {check.name: check.status for check in report.checks}


class CapturedFeedTests(unittest.TestCase):
    def test_settled_seal_without_preimage_is_incomplete_not_a_crash(self):
        record = live_record(SETTLED)
        self.assertIsNone(record["preimage"])
        report = verify_record(record, ctx_for([record]))
        got = statuses(report)
        self.assertEqual(got["preimage"], UNAVAILABLE)
        self.assertIn("preimage not published", next(c.detail for c in report.checks if c.name == "preimage"))
        self.assertEqual(got["proof a.ots"], PASS)
        self.assertEqual(got["proof b.ots"], PASS)
        self.assertEqual(report.verdict, "INCOMPLETE")
        self.assertEqual(report.sealed_before.height, 972200)
        self.assertEqual(report.settlement["resolution"], "no")
        self.assertEqual(report.settlement["settlement_status"], "settled")

    def test_preimage_key_missing_entirely_reads_as_not_published(self):
        record = live_record(SETTLED)
        del record["preimage"]
        report = verify_record(record, ctx_for([record]))
        self.assertEqual(statuses(report)["preimage"], UNAVAILABLE)

    def test_pending_proof_names_the_calendar(self):
        record = live_record(PENDING_SEAL)
        report = verify_record(record, ctx_for([record]))
        detail = {c.name: c.detail for c in report.checks}
        self.assertEqual(statuses(report)["proof a.ots"], PENDING)
        self.assertIn("alice.btc.calendar.opentimestamps.org", detail["proof a.ots"])
        self.assertIn("bob.btc.calendar.opentimestamps.org", detail["proof b.ots"])
        self.assertIsNone(report.sealed_before)
        self.assertIsNone(report.settlement)

    def test_no_bitcoin_leaves_the_block_unchecked(self):
        record = live_record(SETTLED)
        report = verify_record(record, ctx_for([record], headers=None))
        self.assertEqual(statuses(report)["proof a.ots"], UNAVAILABLE)
        self.assertIn("not checked", report.checks[-1].detail)


class SyntheticPreimageTests(unittest.TestCase):
    def test_full_v1_check_passes(self):
        record = copy.deepcopy(SYNTHETIC)
        report = verify_record(record, ctx_for([record]))
        self.assertEqual(report.verdict, "VERIFIED", [c.as_dict() for c in report.checks])
        self.assertEqual(report.forecast["probability"], 0.25)
        self.assertEqual(report.sealed_before.time_utc.isoformat(), "2026-10-19T19:48:07+00:00")

    def test_preimage_matches_the_hash(self):
        digest = hashlib.sha256(SYNTHETIC["preimage"].encode("utf-8")).hexdigest()
        self.assertEqual("sha256:" + digest, SYNTHETIC["hash"])

    def test_edited_preimage_fails(self):
        record = copy.deepcopy(SYNTHETIC)
        record["preimage"] = record["preimage"].replace('"probability":0.25', '"probability":0.75')
        report = verify_record(record, ctx_for([record]))
        self.assertEqual(statuses(report)["preimage hash"], FAIL)
        self.assertEqual(report.verdict, "FAILED")

    def test_feed_showing_a_different_probability_fails(self):
        record = copy.deepcopy(SYNTHETIC)
        record["probability"] = 0.4
        report = verify_record(record, ctx_for([record]))
        self.assertEqual(statuses(report)["sealed fields"], FAIL)

    def test_non_canonical_preimage_fails_form(self):
        text = json.dumps(json.loads(SYNTHETIC["preimage"]), indent=2)
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        record = {"id": "seal_" + digest[:12], "hash": "sha256:" + digest, "preimage": text, "proof_urls": []}
        report = verify_record(record, ctx_for([record]))
        got = statuses(report)
        self.assertEqual(got["preimage hash"], PASS)
        self.assertEqual(got["preimage form"], FAIL)

    def test_wrong_id_fails(self):
        record = copy.deepcopy(SYNTHETIC)
        record["id"] = "seal_000000000000"
        self.assertEqual(statuses(verify_record(record, ctx_for([record])))["id"], FAIL)

    def test_proof_of_another_seal_fails(self):
        record = copy.deepcopy(SYNTHETIC)
        other = (FIXTURES / "proofs" / f"{PENDING_SEAL}.a.ots").read_bytes()
        report = verify_record(record, ctx_for([record], proofs={f"{SETTLED}.a.ots": other}))
        self.assertEqual(statuses(report)["proof a.ots"], FAIL)

    def test_block_with_another_merkle_root_fails(self):
        raw = bytearray.fromhex(BLOCK["header"])
        raw[40] ^= 1
        record = copy.deepcopy(SYNTHETIC)
        report = verify_record(record, ctx_for([record], headers=FixedHeaders({972200: bytes(raw)})))
        self.assertEqual(statuses(report)["proof a.ots"], FAIL)

    def test_v2_record_gets_the_chain_placeholder(self):
        record = copy.deepcopy(SYNTHETIC)
        record["v"] = 2
        report = verify_record(record, ctx_for([record]))
        self.assertEqual(statuses(report)["v2 chain"], SKIPPED)
        self.assertEqual(report.verdict, "INCOMPLETE")


class BlockHeaderTests(unittest.TestCase):
    def test_header_parses_and_hashes(self):
        header = BlockHeader(972200, bytes.fromhex(BLOCK["header"]))
        self.assertEqual(header.hash, BLOCK["hash"])
        self.assertEqual(header.merkle_root.hex(), "e6d993d112a12838b6df16ae0300f088697489621022c12abde46068ca776c01")

    def test_explorers_that_disagree_are_refused(self):
        good = BlockHeader(972200, bytes.fromhex(BLOCK["header"]))
        raw = bytearray.fromhex(BLOCK["header"])
        raw[70] ^= 1
        bad = BlockHeader(972200, bytes(raw))
        source = ExplorerHeaders(explorers=("one", "two"))
        source.fetch = lambda explorer, height: good if explorer == "one" else bad
        from sealverify.bitcoin import BlockError

        with self.assertRaises(BlockError):
            source.header(972200)


class CliTests(unittest.TestCase):
    def run_cli(self, argv, items):
        out = io.StringIO()
        code = cli.main(argv, out=out, ctx=ctx_for(items))
        return code, out.getvalue()

    def test_single_seal_text_output(self):
        code, text = self.run_cli(["verify", SETTLED], [copy.deepcopy(SYNTHETIC)])
        self.assertEqual(code, cli.EXIT_VERIFIED, text)
        self.assertIn("sealed before 2026-10-19 19:48:07 UTC (Bitcoin block 972200)", text)
        self.assertIn("resolution: no", text)

    def test_all_over_the_captured_feed(self):
        code, text = self.run_cli(["verify", "--all"], FEED["items"])
        self.assertEqual(code, cli.EXIT_INCOMPLETE)
        self.assertIn(f"{len(FEED['items'])} seals: 0 verified", text)
        self.assertNotIn("FAILED", text)

    def test_unknown_seal_is_an_error(self):
        code, _text = self.run_cli(["seal_ffffffffffff"], FEED["items"])
        self.assertEqual(code, cli.EXIT_ERROR)

    def test_json_output(self):
        code, text = self.run_cli(["--json", SETTLED], [copy.deepcopy(SYNTHETIC)])
        report = json.loads(text)
        self.assertEqual(report["verdict"], "VERIFIED")
        self.assertEqual(report["sealed_before"]["bitcoin_block"], 972200)


@unittest.skipUnless(os.environ.get("SEALVERIFY_NETWORK_TESTS") == "1", "set SEALVERIFY_NETWORK_TESTS=1 for the live feed")
class LiveFeedTests(unittest.TestCase):
    def test_live_settled_seal(self):
        feed = Feed()
        record = feed.seal(SETTLED)
        report = verify_record(record, Context(feed, headers=ExplorerHeaders()))
        self.assertNotEqual(report.verdict, "FAILED", [c.as_dict() for c in report.checks])
        self.assertEqual(report.sealed_before.height, 972200)


if __name__ == "__main__":
    unittest.main()
