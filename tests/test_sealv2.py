"""Ported from Timepoint's seal tooling (scripts/seal/test_sealv2.py on timepoint-beta master):
the v2 seal format's test vectors (scripts/seal/SCHEMA.md). Two tests that read files outside
the fixtures (the v1 manifest and a forecast file) are left out.

Each vector is an input object, its canonical JSON and the SHA-256 of those
bytes. Needs only the standard library and jcs.py.
"""

import copy
import hashlib
import json
import pathlib
import unittest

from sealverify import sealv2
from sealverify.jcs import canonical_bytes, load_json


ROOT = pathlib.Path(__file__).resolve().parent
FIXTURES = ROOT / "fixtures" / "v2"


def fixture(name):
    return load_json((FIXTURES / name).read_text(encoding="utf-8"))


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class Vectors(unittest.TestCase):
    def check(self, vector):
        canonical = canonical_bytes(vector["object"])
        self.assertEqual(canonical.decode("utf-8"), vector["canonical"], vector["name"])
        self.assertEqual(sha256(vector["canonical"].encode("utf-8")), vector["sha256"], vector["name"])
        self.assertEqual(sealv2.record_hash(vector["object"]), vector["sha256"], vector["name"])
        self.assertEqual(sealv2.load_record(vector["canonical"]), vector["object"], vector["name"])

    def test_every_vector_hashes_to_its_sha256(self):
        vectors = [fixture("genesis.json")] + fixture("log.json")["records"] + fixture("daily-root.json")["roots"]
        for vector in vectors:
            self.check(vector)
        self.assertEqual(len({vector["sha256"] for vector in vectors}), 15)

    def test_no_vector_holds_a_number_that_is_not_an_integer(self):
        def numbers(value):
            if isinstance(value, dict):
                value = list(value.values())
            if isinstance(value, list):
                for item in value:
                    yield from numbers(item)
            elif isinstance(value, (int, float)) and not isinstance(value, bool):
                yield value

        for name in ("genesis.json", "log.json", "daily-root.json"):
            data = fixture(name)
            for vector in data.get("records", data.get("roots", [data])):
                self.assertTrue(all(type(n) is int for n in numbers(vector["object"])), vector["name"])

    def test_refused_objects_are_refused_for_the_stated_reason(self):
        cases = fixture("invalid.json")["cases"]
        self.assertEqual(len(cases), 30)
        for case in cases:
            with self.assertRaises(sealv2.SchemaError, msg=case["name"]) as raised:
                sealv2.record_hash(case["object"])
            self.assertIn(case["error"], str(raised.exception), case["name"])

    def test_a_number_written_with_a_fraction_is_refused_though_it_canonicalizes_the_same(self):
        seal = fixture("log.json")["records"][3]
        text = seal["canonical"].replace('"v":2', '"v":2.0')
        self.assertNotEqual(text, seal["canonical"])
        self.assertEqual(canonical_bytes(load_json(text)).decode("utf-8"), seal["canonical"])
        with self.assertRaises(sealv2.SchemaError):
            sealv2.load_record(text)
        with self.assertRaises(ValueError):  # a duplicate key
            sealv2.load_record(seal["canonical"][:-1] + ',"v":2}')

    def test_the_baseline_names_its_prompt_and_raw_responses_by_hash(self):
        log = fixture("log.json")
        prompt = log["baseline_prompt"]
        self.assertEqual(sha256(prompt["template"].encode("utf-8")), prompt["sha256"])
        seen = 0
        for vector in log["records"]:
            model = (vector["object"].get("baseline") or {}).get("model")
            if model is None:
                continue
            raw = log["baseline_raw_responses"][vector["name"]]
            self.assertEqual((model["prompt_id"], model["prompt_sha256"]), (prompt["id"], prompt["sha256"]))
            self.assertEqual(model["raw_response_sha256"], sealv2.raw_response_hash(raw))
            self.assertEqual(model["raw_response_sha256"], sha256(canonical_bytes(raw)))
            self.assertEqual(model["n_samples"], len(raw))
            seen += 1
        self.assertEqual(seen, 3)


class Names(unittest.TestCase):
    def setUp(self):
        self.names = fixture("names.json")
        self.seal = fixture("log.json")["records"][3]["object"]

    def test_the_table_and_the_skeletons_match_the_fixture(self):
        table = {chr(int(code, 16)): letter for code, letter in self.names["confusables"].items()}
        self.assertEqual(table, sealv2.CONFUSABLES)
        for row in self.names["skeletons"]:
            self.assertEqual(sealv2.skeleton(row["input"]), row["skeleton"], ascii(row["input"]))
        self.assertEqual({row["skeleton"] for row in self.names["skeletons"][:7]}, {"acme corp", "acmecorp"})

    def test_a_blocked_name_is_refused_in_any_script_width_or_case(self):
        for case in self.names["cases"]:
            self.assertEqual(sealv2.names_blocked(case["text"], case["blocked"]), case["refused"], ascii(case))
            seal = dict(self.seal, void_rule=case["text"])
            if case["refused"]:
                with self.assertRaises(sealv2.SchemaError, msg=ascii(case)) as raised:
                    sealv2.validate(seal, blocked=case["blocked"])
                self.assertNotIn("acme", str(raised.exception).lower())
            else:
                sealv2.validate(seal, blocked=case["blocked"])

    def test_a_name_is_found_in_every_text_field(self):
        cafe = "example cafe"
        for vector in fixture("log.json")["records"]:
            record = vector["object"]
            named = "caf" in json.dumps(record).lower()
            if named:
                with self.assertRaises(sealv2.SchemaError):
                    sealv2.validate(record, blocked=[cafe])
            else:
                sealv2.validate(record, blocked=[cafe])


class Genesis(unittest.TestCase):
    def setUp(self):
        self.g = fixture("genesis.json")

    def test_it_commits_the_v1_hashes_sorted_without_rehashing_them(self):
        g = self.g
        self.assertEqual(g["leaves"], sorted(g["v1_hashes"]))
        self.assertEqual(g["object"]["v1_count"], 42)
        self.assertEqual(g["object"]["v1_root"], sealv2.merkle_root(g["leaves"]))
        self.assertEqual(sealv2.genesis(g["v1_hashes"], g["as_of"], g["withdrawn"], g["v1_settled"]), g["object"])

    @unittest.skip("reads the v1 manifest, which lives in timepoint-beta")
    def test_every_leaf_is_a_public_seal_in_the_manifest_and_the_settled_ones_are_settled_there(self):
        manifest = json.loads((ROOT / "seals.json").read_text(encoding="utf-8"))
        public = {s["hash"].removeprefix("sha256:"): s for s in manifest if s["visibility"] == "public"}
        self.assertLessEqual(set(self.g["leaves"]), set(public))
        self.assertEqual(len(self.g["object"]["v1_settled"]), 3)
        for h in self.g["object"]["v1_settled"]:
            self.assertTrue(public[h]["settled"])

    def test_the_withdrawn_seals_are_named_and_what_replaced_them_is_a_leaf(self):
        g = self.g
        self.assertEqual(len(g["object"]["withdrawn"]), 2)
        for row in g["object"]["withdrawn"]:
            self.assertNotIn(row["hash"], g["leaves"])
            self.assertIn(row["replaced_by"], g["leaves"])
        for change in ({"replaced_by": "ab" * 32}, {"hash": g["leaves"][0]}):
            with self.assertRaises(sealv2.SchemaError):
                sealv2.genesis(g["v1_hashes"], g["as_of"], [dict(g["withdrawn"][0], **change)])
        with self.assertRaises(sealv2.SchemaError):
            sealv2.genesis(g["v1_hashes"], g["as_of"], [], ["ab" * 32])

    def test_an_inclusion_proof_shows_one_v1_seal_is_committed(self):
        proof = self.g["inclusion"]
        args = (proof["hash"], proof["index"], proof["count"], proof["proof"], proof["root"])
        self.assertEqual(sealv2.merkle_proof(self.g["leaves"], proof["index"]), proof["proof"])
        self.assertTrue(sealv2.verify_proof(*args))
        self.assertFalse(sealv2.verify_proof("00" * 32, *args[1:]))
        self.assertFalse(sealv2.verify_proof(args[0], args[1] + 1, *args[2:]))
        self.assertFalse(sealv2.verify_proof(*args[:3], proof["proof"][:-1], proof["root"]))


class Merkle(unittest.TestCase):
    def test_the_tree_is_rfc_6962(self):
        a, b, c = ("11" * 32, "22" * 32, "33" * 32)
        leaf = lambda h: hashlib.sha256(b"\x00" + bytes.fromhex(h)).digest()  # noqa: E731
        node = lambda x, y: hashlib.sha256(b"\x01" + x + y).digest()  # noqa: E731
        self.assertEqual(sealv2.merkle_root([a]), leaf(a).hex())
        self.assertEqual(sealv2.merkle_root([a, b]), node(leaf(a), leaf(b)).hex())
        self.assertEqual(sealv2.merkle_root([a, b, c]), node(node(leaf(a), leaf(b)), leaf(c)).hex())
        self.assertNotEqual(sealv2.merkle_root([a, b]), sealv2.merkle_root([b, a]))
        with self.assertRaises(sealv2.SchemaError):
            sealv2.merkle_root([])

    def test_every_leaf_of_every_small_tree_proves(self):
        for count in range(1, 12):
            hashes = [sha256(bytes([i])) for i in range(count)]
            root = sealv2.merkle_root(hashes)
            for index, h in enumerate(hashes):
                self.assertTrue(sealv2.verify_proof(h, index, count, sealv2.merkle_proof(hashes, index), root))

    def test_a_sibling_must_be_exactly_32_bytes(self):
        a, b = "11" * 32, "22" * 32
        root = sealv2.merkle_root([a, b])
        sibling = sealv2.merkle_proof([a, b], 0)[0]
        self.assertTrue(sealv2.verify_proof(a, 0, 2, [sibling], root))
        for bad in (sibling[:-2], sibling + "00", sibling.upper(), "", None, 7):
            self.assertFalse(sealv2.verify_proof(a, 0, 2, [bad], root))
        # A short sibling that would hash to the stated root is still refused.
        short = "22" * 31
        forged = hashlib.sha256(b"\x01" + hashlib.sha256(b"\x00" + bytes.fromhex(a)).digest() + bytes.fromhex(short))
        self.assertFalse(sealv2.verify_proof(a, 0, 2, [short], forged.hexdigest()))
        self.assertFalse(sealv2.verify_proof(a, 0, 2, [sibling], root.upper()))


class Chain(unittest.TestCase):
    def setUp(self):
        log = fixture("log.json")
        self.vectors = log["records"]
        self.records = [vector["object"] for vector in self.vectors]
        self.v1 = log["v1_hashes"]
        self.stamped = log["stamped"]
        self.i = {vector["name"]: index for index, vector in enumerate(self.vectors)}
        self.h = {vector["name"]: vector["sha256"] for vector in self.vectors}

    def rec(self, name, **changes):
        record = copy.deepcopy(self.records[self.i[name]])
        record.update(changes)
        return record

    def upto(self, name):
        """The log through the named record."""
        return copy.deepcopy(self.records[: self.i[name] + 1])

    def add(self, records, *new):
        """Append records, each chained to the one before it. Returns the log and the new hashes."""
        records = list(records)
        added = []
        for record in new:
            record = dict(copy.deepcopy(record), prev=sealv2.record_hash(records[-1]))
            records.append(record)
            added.append(sealv2.record_hash(record))
        return records, added

    def ok(self, records, *new, **options):
        records, _ = self.add(records, *new)
        return sealv2.verify_chain(records, self.v1, **options)

    def refused(self, fragment, records, *new, **options):
        with self.assertRaises(sealv2.SchemaError) as raised:
            self.ok(records, *new, **options)
        self.assertIn(fragment, str(raised.exception))

    def reseal(self, **changes):
        return self.rec("re-seal", **changes)

    def person(self, seal, day="2026-12-18", supersedes=None):
        record = self.rec("settlement-void", seal=seal, settled=day, supersedes=supersedes)
        record["evidence"][0]["date"] = day
        return record

    def dispute(self, target, status="opened", opens=None, remedy=None):
        return self.rec("dispute-opened", target=target, status=status, opens=opens, remedy=remedy)

    # -- the log itself ------------------------------------------------------

    def test_the_log_verifies_and_each_prev_is_the_hash_before_it(self):
        hashes = sealv2.verify_chain(self.records, self.v1, stamped=self.stamped)
        self.assertEqual(hashes, [vector["sha256"] for vector in self.vectors])
        self.assertIsNone(self.records[0]["prev"])
        for name, before in (("seal-1", "settlement-v1-carried-over"), ("seal-2", "seal-1"), ("seal-3", "seal-2")):
            self.assertEqual(self.rec(name)["kind"], "seal")
            self.assertEqual(self.rec(name)["prev"], self.h[before])

    def test_a_removed_or_edited_record_breaks_the_chain(self):
        self.refused("prev is not the hash", self.records[:2] + self.records[3:])
        edited = copy.deepcopy(self.records)
        edited[2]["probability_bp"] = 3600
        self.refused("prev is not the hash", edited)
        self.refused("starts with the genesis", self.records[1:])
        with self.assertRaises(sealv2.SchemaError) as raised:
            sealv2.verify_chain(self.records, self.v1[:-1])
        self.assertIn("does not commit", str(raised.exception))

    def test_two_records_that_share_one_prev_are_a_fork(self):
        self.assertEqual(sealv2.find_forks(self.records), {})
        other = self.rec("seal-2", probability_bp=9900)
        forks = sealv2.find_forks(self.records + [other])
        self.assertEqual(forks, {self.h["seal-1"]: sorted([self.h["seal-2"], sealv2.record_hash(other)])})

    def test_seal_times_never_go_back(self):
        self.refused("earlier than", self.upto("seal-1"), self.rec("seal-2", sealed_at="2026-12-05T14:59:59Z"))
        self.refused("earlier than", self.upto("settlement-v1-carried-over"), self.rec("seal-2", sealed_at="2026-12-04T14:29:18Z"))

    # -- the genesis ---------------------------------------------------------

    def test_the_genesis_is_followed_by_the_v1_settlements_it_lists(self):
        self.refused("followed by the settlements", self.records[:1], self.rec("seal-1"))
        self.refused("followed by the settlements", self.records[:1], self.person(self.v1[1], "2026-12-01"))
        self.refused("already settled", self.upto("settlement-v1-carried-over"), self.person(self.v1[0]))
        self.assertEqual(len(self.ok(self.upto("settlement-v1-carried-over"), self.person(self.v1[1]))), 3)

    def test_the_genesis_lists_must_refer_to_its_leaves(self):
        genesis = self.rec("genesis")
        genesis["withdrawn"][0]["replaced_by"] = "ab" * 32
        self.refused("must be a v1 leaf", [genesis], *self.records[1:3])
        genesis = self.rec("genesis", v1_settled=["ab" * 32])
        self.refused("not a v1 leaf", [genesis])

    # -- re-seals ------------------------------------------------------------

    def test_the_reseal_names_the_seal_it_replaces_and_the_replaced_seal_is_still_settled(self):
        reseal = self.rec("re-seal")
        self.assertEqual(reseal["supersedes"]["seal"], self.h["seal-1"])
        self.assertTrue(reseal["supersedes"]["reason"])
        # A re-seal may state a new probability; the seal it replaces stays in the log and gets its own result.
        flipped = self.reseal(probability_bp=9900)
        hashes = self.ok(self.upto("seal-3"), flipped, self.person(self.h["seal-1"]))
        self.assertIn(self.h["seal-1"], hashes)
        self.assertEqual(self.rec("seal-1")["probability_bp"], 3500)

    def test_a_reseal_keeps_the_window_and_the_source(self):
        base = self.upto("seal-3")
        unrelated = self.reseal()
        unrelated["supersedes"]["seal"] = self.h["seal-3"]
        self.refused("keeps the same window_end", base, unrelated)
        self.refused("keeps the same window_end", base, self.reseal(window_end="2027-06-30"))
        for key, value in (("source", "the Other Agency"), ("source_url", None)):
            changed = self.reseal()
            changed["criteria"][key] = value
            self.refused(f"keeps the same criteria.{key}", base, changed)

    def test_a_reseal_is_made_within_24_hours_by_sealed_at(self):
        base = self.upto("seal-3")
        self.assertEqual(len(self.ok(base, self.reseal(sealed_at="2026-12-06T15:00:00Z"))), 6)
        self.refused("within 24 hours", base, self.reseal(sealed_at="2026-12-06T15:00:01Z"))
        # Its Bitcoin proof may come later than the 24 hours: a slow calendar does not undo an honest re-seal.
        late, (h,) = self.add(base, self.reseal(sealed_at="2026-12-06T15:00:00Z"))
        slow = dict(self.stamped, **{h: "2026-12-08T22:00:00Z"})
        self.assertEqual(len(sealv2.verify_chain(late, self.v1, stamped=slow)), 6)
        pending = {k: v for k, v in self.stamped.items() if k != self.h["re-seal"]}
        self.assertEqual(len(self.ok(self.upto("re-seal"), stamped=pending)), 6)
        self.assertEqual(len(self.ok(self.upto("re-seal"), stamped=pending, now="2026-12-08T00:00:00Z")), 6)
        self.refused("FAILED", self.upto("re-seal"), stamped=pending, now="2026-12-08T00:00:01Z")

    def test_a_seal_proof_must_agree_with_sealed_at(self):
        # seal-1 was sealed 2026-12-05T15:00:00Z: its proof is due by 2026-12-08T00:00:00Z.
        for at in ("2026-12-05T12:59:59Z", "2026-12-08T00:00:01Z"):
            self.refused("the proof's time", self.upto("seal-1"), stamped={self.h["seal-1"]: at})
        for at in ("2026-12-05T13:00:00Z", "2026-12-05T23:30:00Z", "2026-12-08T00:00:00Z"):
            self.assertEqual(len(self.ok(self.upto("seal-1"), stamped={self.h["seal-1"]: at})), 3)
        self.assertEqual(len(self.ok(self.upto("seal-1"), stamped={}, now="2026-12-07T12:00:00Z")), 3)
        self.refused("FAILED", self.upto("seal-1"), stamped={}, now="2026-12-08T00:00:01Z")

    def test_a_seal_is_replaced_once_and_never_when_settled_or_v1(self):
        again = self.reseal(sealed_at="2026-12-05T19:00:00Z")
        again["supersedes"]["reason"] = "A second replacement of the same seal."
        self.refused("not already replaced", self.upto("re-seal"), again)
        settled = self.rec("seal-2", sealed_at="2026-12-05T19:00:00Z", supersedes=self.reseal()["supersedes"])
        settled["supersedes"]["seal"] = self.h["seal-2"]
        self.refused("unsettled v2 seal", self.upto("settlement-auto"), settled)
        v1 = self.reseal()
        v1["supersedes"]["seal"] = self.v1[1]
        self.refused("unsettled v2 seal", self.upto("seal-3"), v1)

    # -- settlements ---------------------------------------------------------

    def test_a_second_settlement_must_name_the_first_and_an_open_dispute_of_it(self):
        correction = self.rec("settlement-correction")
        self.refused("already settled", self.upto("dispute-opened"), dict(correction, supersedes=None))
        self.refused("not an open dispute", self.upto("settlement-auto"), correction)
        wrong = dict(correction, supersedes={"settlement": self.h["seal-3"], "dispute": self.h["dispute-opened"]})
        self.refused("not the seal's standing settlement", self.upto("dispute-opened"), wrong)

    def test_nothing_is_dated_before_the_seal_it_is_about(self):
        self.refused("dated before the seal", self.upto("re-seal"), self.person(self.h["seal-3"], "2026-12-04"))
        early = self.person(self.h["seal-3"])
        early["evidence"][0]["date"] = "2026-11-30"
        self.refused("dated before the seal", self.upto("re-seal"), early)

    # -- disputes ------------------------------------------------------------

    def test_a_correction_cannot_cite_a_rejected_or_closed_dispute(self):
        rejected = self.dispute(self.h["settlement-auto"], "rejected", self.h["dispute-opened"])
        self.refused("not an open dispute", self.upto("dispute-opened"), rejected, self.rec("settlement-correction"))
        second = self.rec("settlement-correction", supersedes={"settlement": self.h["settlement-correction"], "dispute": self.h["dispute-opened"]})
        self.refused("not an open dispute", self.upto("dispute-upheld"), second)
        self.refused("already has a remedy", self.upto("settlement-correction"), second)

    def test_an_upheld_dispute_names_the_remedy_that_answered_it(self):
        opened = self.upto("dispute-opened")
        for remedy in (self.h["seal-3"], self.h["settlement-auto"], self.h["settlement-correction"]):
            upheld = self.dispute(self.h["settlement-auto"], "upheld", self.h["dispute-opened"], remedy)
            self.refused("names the remedy that answered it", opened, upheld)
        wrong = self.rec("dispute-upheld", remedy=self.h["seal-3"])
        self.refused("names the remedy that answered it", self.upto("settlement-correction"), wrong)
        self.refused("opens is not the entry", self.upto("settlement-correction"), self.rec("dispute-upheld", target=self.h["seal-3"]))

    def test_a_dispute_closes_once_and_an_answered_one_is_not_rejected(self):
        rejected = self.dispute(self.h["settlement-auto"], "rejected", self.h["dispute-opened"])
        self.assertEqual(len(self.ok(self.upto("dispute-opened"), rejected)), 9)
        self.refused("is not rejected", self.upto("settlement-correction"), rejected)
        self.refused("already closed", self.upto("dispute-upheld"), self.rec("dispute-upheld"))
        self.refused("already closed", self.upto("dispute-opened"), rejected, rejected)
        self.refused("already has an open dispute", self.upto("dispute-opened"), self.dispute(self.h["settlement-auto"]))
        self.refused("no longer stands", self.upto("dispute-upheld"), self.dispute(self.h["settlement-auto"]))
        self.refused("not an earlier seal or settlement", self.upto("seal-3"), self.dispute("ab" * 32))

    def test_a_seal_under_an_open_dispute_is_resealed_only_as_its_remedy(self):
        records, (opened,) = self.add(self.upto("seal-3"), self.dispute(self.h["seal-1"]))
        self.refused("only as that dispute's remedy", records, self.reseal())
        remedy = self.reseal()
        remedy["supersedes"]["dispute"] = opened
        records, (resealed,) = self.add(records, remedy)
        upheld = self.dispute(self.h["seal-1"], "upheld", opened, resealed)
        self.assertEqual(len(self.ok(records, upheld)), 8)
        self.refused("is not rejected", records, self.dispute(self.h["seal-1"], "rejected", opened))
        # With no dispute open, a re-seal may not claim to answer one.
        self.refused("only as that dispute's remedy", self.upto("seal-3"), remedy)

    def test_a_disputed_seal_can_be_voided_as_the_remedy(self):
        records, (opened,) = self.add(self.upto("re-seal"), self.dispute(self.h["seal-3"]))
        void = self.person(self.h["seal-3"], supersedes={"settlement": None, "dispute": opened})
        records, (voided,) = self.add(records, void)
        self.assertEqual(len(self.ok(records, self.dispute(self.h["seal-3"], "upheld", opened, voided))), 9)
        other = self.person(self.h["seal-2"], supersedes={"settlement": None, "dispute": opened})
        self.refused("not a dispute of what this replaces", records[:-1], other)


class DailyRoot(unittest.TestCase):
    def setUp(self):
        self.vectors = fixture("log.json")["records"]
        self.records = [vector["object"] for vector in self.vectors]
        self.hashes = [vector["sha256"] for vector in self.vectors]
        self.daily = fixture("daily-root.json")
        self.roots = [root["object"] for root in self.daily["roots"]]
        self.committed = self.daily["committed"]
        self.stamped = self.daily["stamped"]
        self.last = self.daily["roots"][2]["sha256"]  # the root of 2026-12-18

    def build(self, *days, hashes=None):
        """Roots from (day, start, end) slices of the log."""
        roots, previous = [], None
        for day, start, end in days:
            roots.append(sealv2.daily_root(day, (hashes or self.hashes)[start:end], previous))
            previous = sealv2.record_hash(roots[-1])
        return roots

    def refused(self, fragment, roots, records=None, **options):
        with self.assertRaises(sealv2.SchemaError) as raised:
            sealv2.verify_roots(roots, records or self.records, **options)
        self.assertIn(fragment, str(raised.exception))

    def without(self, times):
        return {k: v for k, v in times.items() if k != self.last}

    def test_each_root_covers_the_records_since_the_one_before_in_chain_order(self):
        leaves = [root["leaves"] for root in self.daily["roots"]]
        self.assertEqual(sum(leaves, []), self.hashes)
        self.assertEqual(self.build(("2026-12-05", 0, 6), ("2026-12-17", 6, 7), ("2026-12-18", 7, 11)), self.roots)
        self.assertIsNone(self.roots[0]["prev_root"])
        self.assertEqual(self.roots[1]["prev_root"], self.daily["roots"][0]["sha256"])
        self.assertEqual(self.roots[1]["first"], self.roots[1]["head"])
        self.assertEqual(sealv2.verify_roots(self.roots, self.records, self.committed, self.stamped), 11)
        self.assertEqual(sealv2.verify_roots(self.roots[:2], self.records, self.committed, self.stamped), 7)
        proof = self.daily["inclusion"]
        self.assertTrue(
            sealv2.verify_proof(proof["hash"], proof["index"], proof["count"], proof["proof"], proof["root"])
        )

    def test_a_root_is_in_a_public_git_commit_by_one_the_next_morning(self):
        ok = dict(self.committed, **{self.last: "2026-12-19T01:00:00Z"})
        self.assertEqual(sealv2.verify_roots(self.roots, self.records, committed=ok), 11)
        late = dict(self.committed, **{self.last: "2026-12-19T01:00:01Z"})
        self.refused("public git commit by 01:00", self.roots, committed=late)
        missing = self.without(self.committed)
        self.refused("public git commit by 01:00", self.roots, committed=missing)
        self.refused("public git commit by 01:00", self.roots, committed=missing, now="2026-12-19T01:00:01Z")
        self.assertEqual(sealv2.verify_roots(self.roots, self.records, committed=missing, now="2026-12-19T00:30:00Z"), 11)

    def test_a_root_not_on_bitcoin_three_days_later_has_failed(self):
        # A slow calendar is fine: the root of 2026-12-18 is due by 2026-12-21T00:00:00Z, not the next morning.
        self.assertGreater(self.stamped[self.last], "2026-12-20")
        ok = dict(self.stamped, **{self.last: "2026-12-21T00:00:00Z"})
        self.assertEqual(sealv2.verify_roots(self.roots, self.records, self.committed, ok), 11)
        late = dict(self.stamped, **{self.last: "2026-12-21T00:00:01Z"})
        self.refused("FAILED", self.roots, committed=self.committed, stamped=late)
        pending = self.without(self.stamped)
        self.refused("FAILED", self.roots, stamped=pending)
        self.refused("FAILED", self.roots, stamped=pending, now="2026-12-21T00:00:01Z")
        self.assertEqual(sealv2.verify_roots(self.roots, self.records, self.committed, pending, now="2026-12-20T09:00:00Z"), 11)

    def test_a_reseal_is_under_the_same_root_as_its_seal_or_the_next(self):
        self.assertEqual(self.records[5]["supersedes"]["seal"], self.hashes[2])
        self.assertEqual(sealv2.verify_roots(self.build(("2026-12-05", 0, 3), ("2026-12-06", 3, 6))[:1], self.records), 3)
        # seal-1 on Dec 5; another seal and the re-seal on Dec 6, within 24 hours.
        records = copy.deepcopy(self.records[:3])
        other = dict(copy.deepcopy(self.records[3]), sealed_at="2026-12-06T10:00:00Z")
        reseal = dict(copy.deepcopy(self.records[5]), sealed_at="2026-12-06T14:00:00Z")
        for record in (other, reseal):
            records.append(dict(record, prev=sealv2.record_hash(records[-1])))
        hashes = sealv2.verify_chain(records, fixture("log.json")["v1_hashes"])
        same_or_next = self.build(("2026-12-05", 0, 3), ("2026-12-06", 3, 5), hashes=hashes)
        self.assertEqual(sealv2.verify_roots(same_or_next, records), 5)
        skipped = self.build(("2026-12-05", 0, 3), ("2026-12-06", 3, 4), ("2026-12-07", 4, 5), hashes=hashes)
        self.refused("same daily root as the seal it replaces, or the next", skipped, records)

    def test_roots_are_contiguous_and_their_days_increase(self):
        self.refused("prev_root", [self.roots[0], self.roots[2]])
        self.refused("prev_root", self.roots[1:])
        self.refused("first is not the record after", self.build(("2026-12-05", 0, 6), ("2026-12-18", 7, 11)))
        self.refused("first is not the record after", self.build(("2026-12-05", 0, 6), ("2026-12-17", 5, 7)))
        self.refused("first is not the record after", self.build(("2026-12-05", 1, 6)))
        self.refused("day must be later", self.build(("2026-12-17", 0, 7), ("2026-12-17", 7, 8)))
        wrong = dict(self.roots[0], count=5)
        self.refused("count, head or root", [wrong])
        wrong = dict(self.roots[0], count=7)
        self.refused("count, head or root", [wrong])
        self.refused("first is not the record after", [dict(self.roots[0], count=12)])

    def test_no_record_is_dated_after_its_root_and_no_seal_is_held_back(self):
        self.refused("dated after 2026-12-05", self.build(("2026-12-05", 0, 11)))
        self.refused("dated after 2026-12-16", self.build(("2026-12-05", 0, 6), ("2026-12-16", 6, 7)))
        self.refused("dated after 2026-12-17", self.build(("2026-12-05", 0, 6), ("2026-12-17", 6, 11)))
        self.refused("belongs to a day an earlier root closed", self.build(("2026-12-05", 0, 3), ("2026-12-06", 3, 6)))

    def test_a_root_record_is_not_part_of_the_chain(self):
        with self.assertRaises(sealv2.SchemaError):
            sealv2.verify_chain(self.records + [self.roots[0]], fixture("log.json")["v1_hashes"])


if __name__ == "__main__":
    unittest.main()
