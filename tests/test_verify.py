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
from sealverify.verify import FAIL, PASS, PENDING, UNAVAILABLE, verify_record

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

    def test_a_feed_v_is_ignored(self):
        record = copy.deepcopy(SYNTHETIC)
        record["v"] = 2
        report = verify_record(record, ctx_for([record]))
        self.assertEqual(report.version, 1)
        self.assertNotIn("v2 chain", statuses(report))
        self.assertEqual(report.verdict, "VERIFIED")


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
        self.assertIn("resolution (unsealed claim): no", text)
        self.assertIn("hit (unsealed claim): True", text)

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


# ---------------------------------------------------------------------------
# Red team D (2026-12-04): crafted feeds. Each test names the attack it pins.
# ---------------------------------------------------------------------------

import datetime  # noqa: E402
import struct  # noqa: E402

from opentimestamps.core.notary import BitcoinBlockHeaderAttestation  # noqa: E402
from opentimestamps.core.op import OpSHA256  # noqa: E402
from opentimestamps.core.serialize import BytesSerializationContext  # noqa: E402
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp  # noqa: E402

from sealverify.bitcoin import BlockError, bits_to_target  # noqa: E402
from sealverify.verify import UNSEALED, check_sealed_at, Report  # noqa: E402

LOG = json.loads((FIXTURES / "witness" / "log-served.json").read_text(encoding="utf-8"))
V1_HASHES = load("v2/log.json")["v1_hashes"]
UTC = datetime.timezone.utc


def fake_proof(digest, height):
    ts = Timestamp(digest)
    ts.attestations.add(BitcoinBlockHeaderAttestation(height))
    ctx = BytesSerializationContext()
    DetachedTimestampFile(OpSHA256(), ts).serialize(ctx)
    return ctx.getbytes()


class OriginFeed(FakeFeed):
    """A FakeFeed with an origin, the v2 log and a fetch log."""

    base = "https://app.example.invalid"

    def __init__(self, items, proofs=None, log=None):
        super().__init__(items, proofs)
        self.log = log
        self.fetched = []

    def get_bytes(self, path):
        self.fetched.append(path)
        return super().get_bytes(path)

    def get_json(self, path):
        if path.startswith("/public/v1/log") and self.log is not None:
            return copy.deepcopy(self.log)
        raise NotFound(path)

    def seals(self):
        return [{"hash": "sha256:" + h} for h in V1_HASHES] + [
            {"hash": "sha256:" + i["hash"]} for i in LOG["items"] if i["kind"] == "seal"
        ]


def origin_ctx(items, proofs=None, log=None, headers="fixed"):
    if headers == "fixed":
        headers = FixedHeaders({BLOCK["height"]: BLOCK["header"]})
    return Context(OriginFeed(items, proofs, log), headers=headers)


def v2_seal(name="seal-1", **feed_fields):
    item = next(i for i in LOG["items"] if i["kind"] == "seal" and i["hash"] == load("v2/log.json")["records"][
        [r["name"] for r in load("v2/log.json")["records"]].index(name)]["sha256"])
    h = item["hash"]
    record = {"id": "seal_" + h[:12], "hash": "sha256:" + h, "preimage": item["canonical"],
              "proof_urls": [f"/public/v1/seals/seal_{h[:12]}/proof/a.ots", f"/public/v1/seals/seal_{h[:12]}/proof/b.ots"]}
    record.update(feed_fields)
    proofs = {f"seal_{h[:12]}.a.ots": fake_proof(bytes.fromhex(h), 999001),
              f"seal_{h[:12]}.b.ots": fake_proof(bytes.fromhex(h), 999002)}
    return record, proofs


class RedTeamSealTests(unittest.TestCase):
    def test_d1b_unsealed_fields_are_labelled_and_never_verified(self):
        record = copy.deepcopy(SYNTHETIC)
        pre = json.loads(record["preimage"])
        del pre["probability"], pre["window_end"]
        from sealverify.jcs import canonicalize

        text = canonicalize(pre)
        h = hashlib.sha256(text.encode()).hexdigest()
        record.update(id="seal_" + h[:12], hash="sha256:" + h, preimage=text, probability=0.97, window_end="2030-01-01",
                      criteria="Resolves yes if anything happens.")
        report = verify_record(record, ctx_for([record], headers=None))
        self.assertEqual(report.unsealed["probability"], 0.97)
        self.assertIn("criteria", report.unsealed)
        self.assertEqual(statuses(report)["unsealed forecast"], UNAVAILABLE)
        self.assertEqual(statuses(report)["unsealed claims"], UNSEALED)
        self.assertNotEqual(report.verdict, "VERIFIED")
        out = io.StringIO()
        cli.print_report(report, out)
        self.assertIn("unsealed claim: probability = 0.97", out.getvalue())
        self.assertIn("probability not sealed", out.getvalue())

    def test_d1b_d1h_feed_sealed_at_against_the_block(self):
        for claim, status in (("2020-01-01T00:00:00Z", FAIL), ("2026-01-01T00:00:00Z", FAIL),
                              ("2026-10-21T00:00:00Z", FAIL), ("2026-10-19T19:37:43Z", PASS)):
            record = dict(copy.deepcopy(SYNTHETIC), sealed_at=claim)
            report = verify_record(record, ctx_for([record]))
            self.assertEqual(statuses(report)["sealed_at (unsealed claim)"], status, claim)

    def test_d1c_the_same_proof_twice_fails(self):
        record = copy.deepcopy(SYNTHETIC)
        record["proof_urls"] = [record["proof_urls"][0]] * 2
        report = verify_record(record, ctx_for([record]))
        self.assertEqual(statuses(report)["proofs"], FAIL)
        self.assertEqual(report.verdict, "FAILED")

    def test_d1c_two_urls_serving_the_same_bytes_fail(self):
        record = copy.deepcopy(SYNTHETIC)
        a = (FIXTURES / "proofs" / f"{SETTLED}.a.ots").read_bytes()
        report = verify_record(record, ctx_for([record], proofs={f"{SETTLED}.b.ots": a}))
        self.assertEqual(statuses(report)["proof b.ots"], FAIL)

    def test_d1i_proof_urls_off_the_api_origin_are_not_fetched(self):
        record = copy.deepcopy(SYNTHETIC)
        record["proof_urls"] = ["http://169.254.169.254/latest/meta-data/iam", "//evil.example/b.ots"]
        ctx = origin_ctx([record])
        report = verify_record(record, ctx)
        self.assertEqual(statuses(report)["proof iam"], FAIL)
        self.assertEqual(statuses(report)["proof b.ots"], FAIL)
        self.assertEqual(ctx.feed.fetched, [])
        same_origin = copy.deepcopy(SYNTHETIC)
        same_origin["proof_urls"] = [OriginFeed.base + u for u in SYNTHETIC["proof_urls"]]
        self.assertEqual(verify_record(same_origin, origin_ctx([same_origin])).verdict, "VERIFIED")

    def test_d2b_version_comes_from_the_preimage_and_probability_bp_is_compared(self):
        record, proofs = v2_seal(probability=0.95)  # seal-1 sealed 3500 bp; no `v` on the feed
        report = verify_record(record, origin_ctx([record], proofs, log=LOG, headers=None))
        self.assertEqual(report.version, 2)
        self.assertEqual(statuses(report)["sealed fields"], FAIL)
        self.assertIn("probability (feed 0.95, sealed 0.35)", next(c.detail for c in report.checks if c.name == "sealed fields"))
        record, proofs = v2_seal(probability=0.35, question=json.loads(record["preimage"])["forecast"][5:])
        report = verify_record(record, origin_ctx([record], proofs, log=LOG, headers=None))
        self.assertEqual(statuses(report)["sealed fields"], PASS)

    def test_v2_chain_check_reads_the_log(self):
        record, proofs = v2_seal()
        report = verify_record(record, origin_ctx([record], proofs, log=LOG, headers=None))
        self.assertEqual(statuses(report)["v2 schema"], PASS)
        self.assertEqual(statuses(report)["v2 chain"], PASS)
        report = verify_record(record, origin_ctx([record], proofs, log=None, headers=None))
        self.assertEqual(statuses(report)["v2 chain"], UNAVAILABLE)
        self.assertNotEqual(report.verdict, "VERIFIED")
        report = verify_record(record, origin_ctx([record], proofs, log={"items": [], "next_after": None}, headers=None))
        self.assertEqual(statuses(report)["v2 chain"], FAIL)

    def test_d2_unmined_header_fails(self):
        record, proofs = v2_seal()
        h = bytes.fromhex(record["hash"][7:])
        when = datetime.datetime(2026, 12, 5, 16, tzinfo=UTC)
        fake = b"\x00" * 36 + h + struct.pack("<I", int(when.timestamp())) + b"\xff" * 8
        headers = FixedHeaders({999001: fake, 999002: fake})
        report = verify_record(record, origin_ctx([record], proofs, log=LOG, headers=headers))
        self.assertEqual(statuses(report)["proof a.ots"], FAIL)
        self.assertIn("proof of work", next(c.detail for c in report.checks if c.name == "proof a.ots"))
        self.assertEqual(report.verdict, "FAILED")

    def test_v2_sealed_at_must_fit_the_block(self):
        pre = json.loads(v2_seal()[0]["preimage"])  # sealed_at 2026-12-05T15:00:00Z

        class Block:
            height = 1

            def __init__(self, when):
                self.time_utc = when

        for when, status in ((datetime.datetime(2026, 12, 5, 16, tzinfo=UTC), PASS),
                             (datetime.datetime(2026, 12, 5, 12, tzinfo=UTC), FAIL),
                             (datetime.datetime(2026, 12, 8, 3, tzinfo=UTC), FAIL)):
            report = Report("x")
            report.sealed_before = Block(when)
            check_sealed_at({}, pre, 2, report)
            self.assertEqual(report.checks[-1].status, status, when)


class ProofOfWorkTests(unittest.TestCase):
    def test_real_header_meets_its_target(self):
        BlockHeader(972200, bytes.fromhex(BLOCK["header"])).check_work()

    def test_a_header_that_misses_its_target_or_is_too_easy_is_refused(self):
        raw = bytearray.fromhex(BLOCK["header"])
        raw[4] ^= 1  # same nBits, different hash: misses the target
        with self.assertRaises(BlockError):
            BlockHeader(972200, bytes(raw)).check_work()
        easy = bytearray.fromhex(BLOCK["header"])
        easy[72:76] = struct.pack("<I", 0x1D00FFFF)
        with self.assertRaises(BlockError):
            BlockHeader(972200, bytes(easy)).check_work()  # difficulty 1 at a 2026 height
        self.assertEqual(bits_to_target(0x1D00FFFF), 0xFFFF << 208)
