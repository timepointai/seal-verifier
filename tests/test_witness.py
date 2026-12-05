"""The git witness (sealverify/witness.py) and the roots check (sealverify/roots.py), offline.

fixtures/witness/roots-served.json is GET /public/v1/log/roots in the server's shape, filled
with the three daily roots of fixtures/v2/daily-root.json; log-served.json is GET /public/v1/log
filled with the records of fixtures/v2/log.json.
"""

import base64
import copy
import datetime
import hashlib
import io
import json
import os
import pathlib
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.serialize import BytesSerializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

from sealverify import roots, witness
from sealverify.bitcoin import FixedHeaders
from sealverify.feed import FeedError, NotFound
from sealverify.github import WitnessCommit
from sealverify.jcs import canonicalize, load_json
from sealverify.proofs import Context
from sealverify.verify import FAIL, PASS, PENDING, UNAVAILABLE

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
SERVED = json.loads((FIXTURES / "witness" / "roots-served.json").read_text(encoding="utf-8"))
LOG = json.loads((FIXTURES / "witness" / "log-served.json").read_text(encoding="utf-8"))
V1_HASHES = json.loads((FIXTURES / "v2" / "log.json").read_text(encoding="utf-8"))["v1_hashes"]
UTC = datetime.timezone.utc
DAY1, DAY2, DAY3 = SERVED["items"]


def served(*items):
    return {"items": [copy.deepcopy(i) for i in items]}


def altered(item, **changes):
    """A self-consistent root for the same day with different contents (a rewritten log)."""
    record = load_json(item["canonical"])
    record.update(changes)
    canonical = canonicalize(record)
    return dict(item, canonical=canonical, hash=hashlib.sha256(canonical.encode("utf-8")).hexdigest())


def seal_list():
    v2 = [{"hash": "sha256:" + i["hash"]} for i in LOG["items"] if i["kind"] == "seal"]
    return [{"hash": "sha256:" + h} for h in V1_HASHES] + v2


class FakeFeed:
    def __init__(self, body=None, error=None, log=None, log_error=None, seals=None):
        self.body = body
        self.error = error
        self.log = log
        self.log_error = log_error
        self._seals = seals if seals is not None else seal_list()
        self.paths = []

    def get_json(self, path):
        self.paths.append(path)
        if path == witness.ROOTS_PATH:
            if self.error:
                raise self.error
            return copy.deepcopy(self.body)
        if path.startswith("/public/v1/log"):
            if self.log_error:
                raise self.log_error
            if self.log is None:
                raise NotFound(path)
            return copy.deepcopy(self.log)
        raise NotFound(path)

    def seals(self):
        return copy.deepcopy(self._seals)


def fake_stamper(digest):
    return {"a": b"A" + digest, "b": b"B" + digest}


class FakeGitHub:
    """GitHub's view: the commits it lists on main, signed by web-flow unless told otherwise."""

    def __init__(self, commits=None):
        self.listed = dict(commits or {})
        self.created = []

    def commits(self, repo, branch="main", path="roots"):
        return self.listed

    def create_commit(self, repo, branch, head, headline, files):
        oid = hashlib.sha1(f"{head}{headline}".encode()).hexdigest()
        self.created.append((repo, branch, head, headline, files))
        return oid


def signed(sha, when, verified=True, login="web-flow", email="noreply@github.com"):
    t = datetime.datetime.fromisoformat(when.replace("Z", "+00:00"))
    return WitnessCommit(sha, verified, "valid" if verified else "unsigned", login, email, t, t + datetime.timedelta(seconds=1))


def fake_proof(digest, height):
    ts = Timestamp(digest)
    ts.attestations.add(BitcoinBlockHeaderAttestation(height))
    ctx = BytesSerializationContext()
    DetachedTimestampFile(OpSHA256(), ts).serialize(ctx)
    return ctx.getbytes()


def unmined_header(merkle_root, when):
    return b"\x00" * 36 + merkle_root + struct.pack("<I", int(when.timestamp())) + b"\xff" * 8


def git(repo, *args, when=None):
    env = dict(os.environ)
    if when:
        env["GIT_COMMITTER_DATE"] = env["GIT_AUTHOR_DATE"] = when
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env).stdout


class RepoTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = pathlib.Path(self._tmp.name)
        self.roots = self.repo / witness.ROOTS_DIR

    def tearDown(self):
        self._tmp.cleanup()

    def run_witness(self, body=None, error=None, commit=False, now=None, stamper=None, upgrader=None, plan=None):
        out, err = io.StringIO(), io.StringIO()
        code = witness.run(FakeFeed(body, error), self.repo, commit=commit, now=now, out=out, err=err,
                           stamper=stamper, upgrader=upgrader, plan_path=plan)
        return code, out.getvalue(), err.getvalue()

    def lines(self, month="2026-12"):
        path = self.roots / month[:4] / f"{month}.jsonl"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


class ServedRootTests(unittest.TestCase):
    def test_entry_carries_the_root_fields_as_served(self):
        entry = witness.entry_from_served(DAY2)
        self.assertEqual(entry["day"], "2026-12-17")
        self.assertEqual(entry["hash"], DAY2["hash"])
        self.assertEqual(entry["prev_root"], DAY1["hash"])
        self.assertEqual((entry["count"], entry["first_seq"], entry["last_seq"]), (1, 6, 6))
        self.assertEqual(entry["canonical"], DAY2["canonical"])
        line = witness.line(entry)
        self.assertEqual(line, canonicalize(json.loads(line)) + "\n")

    def test_hash_must_be_sha256_of_the_canonical_text(self):
        with self.assertRaisesRegex(witness.InvalidRoot, "SHA-256 of the canonical text"):
            witness.entry_from_served(dict(DAY1, hash="0" * 64))

    def test_canonical_text_must_be_canonical(self):
        text = DAY1["canonical"].replace('{"count"', '{ "count"')
        bad = dict(DAY1, canonical=text, hash=hashlib.sha256(text.encode()).hexdigest())
        with self.assertRaisesRegex(witness.InvalidRoot, "not RFC 8785"):
            witness.entry_from_served(bad)

    def test_day_must_match_the_record(self):
        with self.assertRaisesRegex(witness.InvalidRoot, "day is"):
            witness.entry_from_served(dict(DAY1, day="2026-12-06"))


class WitnessTests(RepoTest):
    def test_404_means_not_live_yet_and_writes_nothing(self):
        code, out, _ = self.run_witness(error=NotFound("404"))
        self.assertEqual(code, 0)
        self.assertIn("not live yet", out)
        self.assertFalse(self.roots.exists())

    def test_other_feed_errors_fail(self):
        code, _, err = self.run_witness(error=FeedError("HTTP 502"))
        self.assertEqual(code, 2)
        self.assertIn("502", err)

    def test_body_that_is_not_a_list_fails(self):
        code, _, _ = self.run_witness(body={"roots": []})
        self.assertEqual(code, 2)

    def test_new_roots_are_appended_once(self):
        code, out, _ = self.run_witness(served(DAY1))
        self.assertEqual(code, 0)
        self.assertIn(f"witness: root 2026-12-05 {DAY1['hash'][:12]}", out)
        code, out, _ = self.run_witness(served(DAY1, DAY2))
        self.assertEqual(code, 0)
        self.assertEqual([json.loads(l)["day"] for l in self.lines()], ["2026-12-05", "2026-12-17"])
        code, out, _ = self.run_witness(served(DAY1, DAY2))
        self.assertEqual(code, 0)
        self.assertIn("all already witnessed", out)
        self.assertEqual(len(self.lines()), 2)

    def test_roots_land_in_their_month_file(self):
        january = altered(DAY2, day="2027-01-02")
        january["day"] = "2027-01-02"
        self.run_witness(served(DAY1, january))
        self.assertEqual(len(self.lines("2026-12")), 1)
        self.assertEqual(json.loads(self.lines("2027-01")[0])["hash"], january["hash"])

    def test_invalid_served_root_writes_nothing(self):
        code, _, err = self.run_witness(served(DAY1, dict(DAY2, hash="f" * 64)))
        self.assertEqual(code, 1)
        self.assertIn("invalid served root", err)
        self.assertFalse(self.roots.exists())

    def test_conflict_keeps_the_witnessed_line_and_records_it(self):
        self.run_witness(served(DAY1))
        before = self.lines()
        rewritten = altered(DAY1, count=4)
        now = datetime.datetime(2026, 12, 7, 0, 20, tzinfo=UTC)
        code, _, err = self.run_witness(served(rewritten, DAY2), now=now)
        self.assertEqual(code, 1)
        self.assertIn("::error::CONFLICT 2026-12-05", err)
        self.assertEqual(self.lines()[0], before[0])
        self.assertEqual(json.loads(self.lines()[1])["day"], "2026-12-17")  # new days are still witnessed
        record = (self.roots / witness.CONFLICTS).read_text(encoding="utf-8")
        self.assertIn(DAY1["hash"], record)
        self.assertIn(rewritten["hash"], record)
        self.assertIn("first seen: 2026-12-07T00:20:00Z", record)
        code, _, _ = self.run_witness(served(rewritten, DAY2))
        self.assertEqual(code, 1)
        self.assertEqual((self.roots / witness.CONFLICTS).read_text(encoding="utf-8"), record)

    def test_a_witnessed_day_that_disappears_is_a_conflict(self):
        self.run_witness(served(DAY1, DAY2))
        code, _, err = self.run_witness(served(DAY2))
        self.assertEqual(code, 1)
        self.assertIn("nothing for that day", err)
        self.assertIn("not served any more", (self.roots / witness.CONFLICTS).read_text(encoding="utf-8"))
        self.assertEqual(len(self.lines()), 2)

    def test_same_day_served_twice_differently_is_invalid(self):
        code, _, err = self.run_witness(served(DAY1, altered(DAY1, count=4)))
        self.assertEqual(code, 1)
        self.assertIn("served twice", err)


class StampAndPlanTests(RepoTest):
    def plan(self):
        return json.loads((self.repo / "plan.json").read_text())

    def test_each_line_is_stamped_beside_it_in_the_same_commit(self):
        self.run_witness(served(DAY1, DAY2), stamper=fake_stamper, plan=self.repo / "plan.json")
        entry = witness.load_witnessed(self.roots)["2026-12-05"]
        digest = hashlib.sha256(witness.line(entry).rstrip("\n").encode()).digest()
        self.assertEqual((self.roots / "2026" / "2026-12-05.a.ots").read_bytes(), b"A" + digest)
        plan = self.plan()
        self.assertEqual([c["message"] for c in plan], [f"witness: root 2026-12-05 {DAY1['hash'][:12]}",
                                                        f"witness: root 2026-12-17 {DAY2['hash'][:12]}"])
        self.assertEqual(sorted(plan[0]["files"]), ["roots/2026/2026-12-05.a.ots", "roots/2026/2026-12-05.b.ots",
                                                    "roots/2026/2026-12.jsonl"])
        # Each commit carries the file as it was at that root: the first holds one line, the second two.
        self.assertEqual(base64.b64decode(plan[0]["files"]["roots/2026/2026-12.jsonl"]).count(b"\n"), 1)
        self.assertEqual(base64.b64decode(plan[1]["files"]["roots/2026/2026-12.jsonl"]).count(b"\n"), 2)

    def test_a_missed_calendar_is_stamped_on_a_later_run(self):
        self.run_witness(served(DAY1), stamper=lambda d: {"a": b"A" + d})
        self.assertFalse((self.roots / "2026" / "2026-12-05.b.ots").exists())
        out, err = io.StringIO(), io.StringIO()
        witness.run(FakeFeed(served(DAY1)), self.repo, out=out, err=err, stamper=fake_stamper, plan_path=self.repo / "plan.json")
        self.assertTrue((self.roots / "2026" / "2026-12-05.b.ots").exists())
        self.assertEqual([c["message"] for c in self.plan()], ["witness: proofs 2026-12-05"])
        self.assertEqual(list(self.plan()[0]["files"]), ["roots/2026/2026-12-05.b.ots"])

    def test_pending_proofs_are_upgraded_and_committed(self):
        self.run_witness(served(DAY1), stamper=fake_stamper)
        upgraded = lambda raw, digest: raw + b"+" if raw.startswith(b"A") else None  # noqa: E731
        self.run_witness(served(DAY1), upgrader=upgraded, plan=self.repo / "plan.json")
        self.assertTrue((self.roots / "2026" / "2026-12-05.a.ots").read_bytes().endswith(b"+"))
        self.assertEqual(list(self.plan()[0]["files"]), ["roots/2026/2026-12-05.a.ots"])

    def test_publish_chains_api_commits_from_the_checkout_head(self):
        git(self.repo, "init", "-q", "-b", "main")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "init")
        head = git(self.repo, "rev-parse", "HEAD").strip()
        self.run_witness(served(DAY1, DAY2), stamper=fake_stamper, plan=self.repo / "plan.json")
        gh = FakeGitHub()
        code = witness.publish(self.repo, self.repo / "plan.json", "owner/witness", github=gh, out=io.StringIO())
        self.assertEqual(code, 0)
        self.assertEqual([c[3] for c in gh.created], [f"witness: root 2026-12-05 {DAY1['hash'][:12]}",
                                                     f"witness: root 2026-12-17 {DAY2['hash'][:12]}"])
        self.assertEqual(gh.created[0][2], head)
        self.assertEqual(gh.created[1][2], hashlib.sha1(f"{head}{gh.created[0][3]}".encode()).hexdigest())
        self.assertEqual(gh.created[0][4]["roots/2026/2026-12.jsonl"].count(b"\n"), 1)

    def test_publish_with_an_empty_plan_does_nothing(self):
        (self.repo / "plan.json").write_text("[]")
        out = io.StringIO()
        self.assertEqual(witness.publish(self.repo, self.repo / "plan.json", "o/r", github=FakeGitHub(), out=out), 0)
        self.assertIn("nothing to commit", out.getvalue())


class GitRepoTest(RepoTest):
    def setUp(self):
        super().setUp()
        git(self.repo, "init", "-q", "-b", "main")
        git(self.repo, "config", "user.name", "test")
        git(self.repo, "config", "user.email", "test@example.invalid")
        git(self.repo, "config", "commit.gpgsign", "false")
        (self.repo / "README.md").write_text("witness\n")
        git(self.repo, "add", "README.md")
        git(self.repo, "commit", "-q", "-m", "init", when="2026-12-01T00:00:00Z")

    def witness_at(self, when, *items):
        with mock.patch.dict(os.environ, {"GIT_COMMITTER_DATE": when, "GIT_AUTHOR_DATE": when}):
            return self.run_witness(served(*items), commit=True)

    def github_for(self, **times):
        """GitHub signs each local witness commit at the given time (by commit subject day), else at its local time."""
        listed = {}
        for row in git(self.repo, "log", "--format=%H %cI %s").splitlines():
            sha, when, subject = row.split(" ", 2)
            day = subject.split(" ")[2] if subject.startswith("witness: root") else None
            listed[sha] = signed(sha, times.get(day.replace("-", "_") if day else "", when))
        return FakeGitHub(listed)


class CommitTests(GitRepoTest):
    def test_each_new_root_is_its_own_commit(self):
        code, _, _ = self.witness_at("2026-12-19T00:20:00Z", DAY1, DAY2)
        self.assertEqual(code, 0)
        subjects = git(self.repo, "log", "--format=%s").splitlines()
        self.assertEqual(subjects[:2], [f"witness: root 2026-12-17 {DAY2['hash'][:12]}", f"witness: root 2026-12-05 {DAY1['hash'][:12]}"])
        self.assertEqual(git(self.repo, "status", "--porcelain"), "")

    def test_conflict_record_is_committed(self):
        self.witness_at("2026-12-06T00:20:00Z", DAY1)
        code, _, _ = self.witness_at("2026-12-07T00:20:00Z", altered(DAY1, count=4))
        self.assertEqual(code, 1)
        self.assertEqual(git(self.repo, "log", "-1", "--format=%s"), "witness: conflict on 2026-12-05\n")
        self.assertEqual(git(self.repo, "status", "--porcelain"), "")


class RootsCheckTests(GitRepoTest):
    def check(self, now, items=(DAY1, DAY2, DAY3), github=None, chain=("skipped", "test"), ctx=None, proofs=None, served=True):
        entries = [witness.entry_from_served(i) for i in items]
        github = github or self.github_for()
        return roots.check_roots(
            entries, witness.load_witnessed(self.roots), roots.witness_commits(self.repo), now, ctx=ctx,
            proofs=proofs, chain=chain, github=("ok", github.listed), roots_dir=self.roots, served=served,
        )

    def statuses(self, report):
        return {name: status for name, status, _ in report.checks}

    def details(self, report):
        return {name: detail for name, _, detail in report.checks}

    def test_github_signed_commit_on_time_passes_and_late_fails(self):
        self.witness_at("2026-12-06T00:20:00Z", DAY1)
        self.witness_at("2026-12-18T00:20:00Z", DAY2)
        gh = self.github_for(**{"2026_12_17": "2026-12-18T01:30:00Z"})
        day1, day2 = self.check(datetime.datetime(2026, 12, 20, tzinfo=UTC), items=(DAY1, DAY2), github=gh)
        self.assertEqual(self.statuses(day1)["git witness"], PASS)
        self.assertEqual(self.statuses(day2)["git witness"], FAIL)
        self.assertIn("LATE: GitHub committed", self.details(day2)["git witness"])

    def test_backdated_local_commit_not_on_github_fails(self):
        # Red team D3: a commit made with GIT_COMMITTER_DATE set before the deadline, never pushed through GitHub.
        self.witness_at("2026-12-06T00:10:00Z", DAY1)
        (report,) = self.check(datetime.datetime(2026, 12, 7, tzinfo=UTC), items=(DAY1,), github=FakeGitHub())
        self.assertEqual(self.statuses(report)["git witness"], FAIL)
        self.assertIn("is not on", self.details(report)["git witness"])
        self.assertEqual(report.verdict, "FAILED")

    def test_unsigned_or_user_signed_commit_fails(self):
        self.witness_at("2026-12-06T00:10:00Z", DAY1)
        sha = git(self.repo, "rev-parse", "HEAD").strip()
        for commit in (signed(sha, "2026-12-06T00:10:00Z", verified=False),
                       signed(sha, "2026-12-06T00:10:00Z", login="someone", email="someone@example.invalid")):
            (report,) = self.check(datetime.datetime(2026, 12, 7, tzinfo=UTC), items=(DAY1,), github=FakeGitHub({sha: commit}))
            self.assertEqual(self.statuses(report)["git witness"], FAIL)
            self.assertIn("not signed by GitHub", self.details(report)["git witness"])

    def test_github_time_wins_over_the_local_commit_date(self):
        self.witness_at("2026-12-06T00:10:00Z", DAY1)  # local date on time
        sha = git(self.repo, "rev-parse", "HEAD").strip()
        late = signed(sha, "2026-12-09T12:00:00Z")
        (report,) = self.check(datetime.datetime(2026, 12, 10, tzinfo=UTC), items=(DAY1,), github=FakeGitHub({sha: late}))
        self.assertEqual(self.statuses(report)["git witness"], FAIL)

    def test_verified_at_bounds_a_backdated_signed_date(self):
        self.witness_at("2026-12-06T00:10:00Z", DAY1)
        sha = git(self.repo, "rev-parse", "HEAD").strip()
        commit = signed(sha, "2026-12-06T00:10:00Z")
        commit.verified_at = datetime.datetime(2026, 12, 8, tzinfo=UTC)
        (report,) = self.check(datetime.datetime(2026, 12, 10, tzinfo=UTC), items=(DAY1,), github=FakeGitHub({sha: commit}))
        self.assertEqual(self.statuses(report)["git witness"], FAIL)

    def test_github_unreachable_is_incomplete_not_verified(self):
        self.witness_at("2026-12-06T00:10:00Z", DAY1)
        entries = [witness.entry_from_served(DAY1)]
        (report,) = roots.check_roots(entries, witness.load_witnessed(self.roots), roots.witness_commits(self.repo),
                                      datetime.datetime(2026, 12, 7, tzinfo=UTC), github=("unavailable", "HTTP 403"),
                                      roots_dir=self.roots, served=False)
        self.assertEqual(self.statuses(report)["git witness"], UNAVAILABLE)
        self.assertIn("pusher's claim", self.details(report)["git witness"])

    def test_missing_is_pending_before_the_deadline_and_failed_after(self):
        (pending,) = self.check(datetime.datetime(2026, 12, 6, 0, 30, tzinfo=UTC), items=(DAY1,))
        self.assertEqual(self.statuses(pending)["git witness"], PENDING)
        (missing,) = self.check(datetime.datetime(2026, 12, 6, 1, 1, tzinfo=UTC), items=(DAY1,))
        self.assertEqual(self.statuses(missing)["git witness"], FAIL)
        self.assertEqual(missing.verdict, "FAILED")

    def test_commit_is_the_first_that_added_the_line(self):
        self.witness_at("2026-12-06T00:20:00Z", DAY1)
        first = git(self.repo, "rev-parse", "HEAD").strip()
        path = self.roots / "2026" / "2026-12.jsonl"
        path.write_text(path.read_text() + "\n")
        git(self.repo, "commit", "-q", "-am", "touch", when="2026-12-09T00:00:00Z")
        when, sha = roots.witness_commits(self.repo)[DAY1["hash"]]
        self.assertEqual((when, sha), (datetime.datetime(2026, 12, 6, 0, 20, tzinfo=UTC), first))

    def test_log_that_verifies_passes_each_root(self):
        from sealverify.log import load_chain

        chain = ("ok", load_chain(FakeFeed(log=LOG)))
        reports = self.check(datetime.datetime(2026, 12, 6, 0, 30, tzinfo=UTC), chain=chain)
        for report in reports:
            self.assertEqual(self.statuses(report)["log"], PASS, report.as_dict())
        self.assertIn("covers log records 7 to 10", self.details(reports[2])["log"])

    def test_root_over_records_the_log_does_not_hold_fails(self):
        # Red team D3: a root whose first/head/root name records that are not served.
        from sealverify.log import load_chain

        chain = ("ok", load_chain(FakeFeed(log=LOG)))
        junk = altered(DAY1, root="ee" * 32)
        (report,) = self.check(datetime.datetime(2026, 12, 6, 0, 30, tzinfo=UTC), items=(junk,), chain=chain)
        self.assertEqual(self.statuses(report)["log"], FAIL)
        self.assertIn("does not match the records it covers", self.details(report)["log"])

    def test_served_seq_range_must_match_the_coverage(self):
        from sealverify.log import load_chain

        chain = ("ok", load_chain(FakeFeed(log=LOG)))
        (report,) = self.check(datetime.datetime(2026, 12, 6, tzinfo=UTC), items=(dict(DAY1, last_seq=4),), chain=chain)
        self.assertEqual(self.statuses(report)["log"], FAIL)

    def test_empty_or_broken_log_fails_and_missing_log_is_never_verified(self):
        from sealverify.log import LogError, load_chain

        with self.assertRaises(ValueError):
            load_chain(FakeFeed(log={"items": [], "next_after": None}))
        broken = copy.deepcopy(LOG)
        broken["items"][1]["canonical"] = broken["items"][1]["canonical"].replace("2026-12-01", "2026-12-02")
        with self.assertRaises(LogError):
            load_chain(FakeFeed(log=broken))
        dropped = copy.deepcopy(LOG)
        del dropped["items"][2]
        with self.assertRaises(LogError):
            load_chain(FakeFeed(log=dropped))
        self.assertIsNone(load_chain(FakeFeed(log=None)))
        (report,) = self.check(datetime.datetime(2026, 12, 6, tzinfo=UTC), items=(DAY1,), chain=("missing", None))
        self.assertEqual(self.statuses(report)["log"], UNAVAILABLE)
        self.assertNotEqual(report.verdict, "VERIFIED")

    def test_the_genesis_must_commit_exactly_the_listed_v1_seals(self):
        from sealverify import sealv2
        from sealverify.log import load_chain

        with self.assertRaises(sealv2.SchemaError):
            load_chain(FakeFeed(log=LOG, seals=seal_list() + [{"hash": "sha256:" + "ab" * 32}]))

    def test_line_stamps_deadline(self):
        self.witness_at("2026-12-06T00:20:00Z", DAY1)
        ctx = Context(None, headers=None)
        (early,) = self.check(datetime.datetime(2026, 12, 7, tzinfo=UTC), items=(DAY1,), ctx=ctx)
        self.assertEqual(self.statuses(early)["witness line on Bitcoin"], PENDING)
        (late,) = self.check(datetime.datetime(2026, 12, 8, 0, 1, tzinfo=UTC), items=(DAY1,), ctx=ctx)
        self.assertEqual(self.statuses(late)["witness line on Bitcoin"], FAIL)

    def test_unmined_header_for_a_line_or_root_proof_fails(self):
        # Red team D2/D3b: a header source hands back a header with no proof of work.
        self.witness_at("2026-12-06T00:20:00Z", DAY1)
        entry = witness.load_witnessed(self.roots)["2026-12-05"]
        digest = witness.line_digest(entry)
        for name in ("a", "b"):
            (self.roots / "2026" / f"2026-12-05.{name}.ots").write_bytes(fake_proof(digest, 999002 + (name == "b")))
        root_digest = bytes.fromhex(DAY1["hash"])
        proofs = {"2026-12-05": {"a": base64.b64encode(fake_proof(root_digest, 999002)).decode(),
                                 "b": base64.b64encode(fake_proof(root_digest, 999003)).decode()}}
        when = datetime.datetime(2026, 12, 6, 9, tzinfo=UTC)
        headers = FixedHeaders({999002: unmined_header(digest, when), 999003: unmined_header(digest, when)})
        (report,) = self.check(datetime.datetime(2026, 12, 7, tzinfo=UTC), items=(DAY1,), ctx=Context(None, headers=headers), proofs=proofs)
        got = self.statuses(report)
        self.assertEqual(got["witness line a"], FAIL)
        self.assertIn("proof of work", self.details(report)["witness line a"])
        self.assertEqual(got["root proof a"], FAIL)  # root proofs name block 999002, whose header commits another root
        self.assertEqual(report.verdict, "FAILED")

    def test_identical_root_proofs_fail(self):
        self.witness_at("2026-12-06T00:20:00Z", DAY1)
        same = base64.b64encode(fake_proof(bytes.fromhex(DAY1["hash"]), 999002)).decode()
        (report,) = self.check(datetime.datetime(2026, 12, 7, tzinfo=UTC), items=(DAY1,), ctx=Context(None),
                               proofs={"2026-12-05": {"a": same, "b": same}})
        self.assertEqual(self.statuses(report)["root proofs"], FAIL)

    def test_conflicting_witnessed_line_fails(self):
        self.witness_at("2026-12-06T00:20:00Z", DAY1)
        (report,) = self.check(datetime.datetime(2026, 12, 6, 0, 30, tzinfo=UTC), items=(altered(DAY1, count=4),))
        self.assertEqual(self.statuses(report)["witnessed line"], FAIL)

    def test_cli_roots_offline_is_incomplete(self):
        self.witness_at("2026-12-06T00:20:00Z", DAY1)
        out = io.StringIO()
        code = roots.main(["--repo", str(self.repo), "--offline", "--no-bitcoin"], out=out, github=self.github_for(),
                          feed=FakeFeed(), ctx=Context(None, headers=None))
        self.assertEqual(code, 3)
        self.assertIn("2026-12-05  INCOMPLETE", out.getvalue())
        self.assertIn("[ok  ] git witness: GitHub-signed commit", out.getvalue())
        self.assertIn("[skip] log", out.getvalue())

    def test_cli_roots_404_is_not_live_yet(self):
        out = io.StringIO()
        code = roots.main(["--repo", str(self.repo), "--no-github"], out=out, feed=FakeFeed(error=NotFound("404")),
                          ctx=Context(None))
        self.assertEqual(code, 3)
        self.assertIn("not live yet", out.getvalue())

    def test_cli_reads_the_log(self):
        # Red team D3: `roots` used to read only /log/roots.
        self.witness_at("2026-12-06T00:20:00Z", DAY1)
        feed = FakeFeed(served(DAY1), log={"items": [], "next_after": None})
        out = io.StringIO()
        code = roots.main(["--repo", str(self.repo), "--no-bitcoin"], out=out, feed=feed, ctx=Context(feed, headers=None),
                          github=self.github_for())
        self.assertEqual(code, 1)
        self.assertIn("/public/v1/log", feed.paths)
        self.assertIn("[FAIL] log: the log does not verify", out.getvalue())

    def test_shallow_clone_is_refused(self):
        clone = self.repo / "shallow"
        self.witness_at("2026-12-06T00:20:00Z", DAY1)
        self.witness_at("2026-12-18T00:20:00Z", DAY2)
        subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{self.repo}", str(clone)], check=True, capture_output=True)
        with self.assertRaisesRegex(RuntimeError, "shallow"):
            roots.witness_commits(clone)


class LogPagingTests(unittest.TestCase):
    def test_pages_are_followed_and_must_move_forward(self):
        from sealverify.log import fetch_log

        class Paged:
            def __init__(self, pages):
                self.pages = pages
                self.paths = []

            def get_json(self, path):
                self.paths.append(path)
                return self.pages[path]

        items = LOG["items"]
        feed = Paged({"/public/v1/log": {"items": items[:4], "next_after": 3},
                      "/public/v1/log?after=3": {"items": items[4:], "next_after": None}})
        self.assertEqual(fetch_log(feed), items)
        stuck = Paged({"/public/v1/log": {"items": items[:4], "next_after": 3},
                       "/public/v1/log?after=3": {"items": [], "next_after": 3}})
        with self.assertRaises(FeedError):
            fetch_log(stuck)


if __name__ == "__main__":
    unittest.main()
