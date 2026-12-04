"""The git witness (sealverify/witness.py) and the roots check (sealverify/roots.py), offline.

fixtures/witness/roots-served.json is GET /public/v1/log/roots in the server's shape, filled
with the two daily roots of fixtures/v2/daily-root.json.
"""

import copy
import datetime
import hashlib
import io
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

from sealverify import cli, roots, witness
from sealverify.feed import FeedError, NotFound
from sealverify.jcs import canonicalize, load_json
from sealverify.verify import FAIL, PASS, PENDING

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
SERVED = json.loads((FIXTURES / "witness" / "roots-served.json").read_text(encoding="utf-8"))
UTC = datetime.timezone.utc
DAY1, DAY2 = SERVED["items"][0], SERVED["items"][1]


def served(*items):
    return {"items": [copy.deepcopy(i) for i in items]}


def altered(item, **changes):
    """A self-consistent root for the same day with different contents (a rewritten log)."""
    record = load_json(item["canonical"])
    record.update(changes)
    canonical = canonicalize(record)
    return dict(item, canonical=canonical, hash=hashlib.sha256(canonical.encode("utf-8")).hexdigest())


class FakeFeed:
    def __init__(self, body=None, error=None):
        self.body = body
        self.error = error

    def get_json(self, path):
        assert path == witness.ROOTS_PATH
        if self.error:
            raise self.error
        return copy.deepcopy(self.body)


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

    def run_witness(self, body=None, error=None, commit=False, now=None):
        out, err = io.StringIO(), io.StringIO()
        code = witness.run(FakeFeed(body, error), self.repo, commit=commit, now=now, out=out, err=err)
        return code, out.getvalue(), err.getvalue()

    def lines(self, month="2026-12"):
        path = self.roots / month[:4] / f"{month}.jsonl"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


class ServedRootTests(unittest.TestCase):
    def test_entry_carries_the_root_fields_as_served(self):
        entry = witness.entry_from_served(DAY2)
        self.assertEqual(entry["day"], "2026-12-18")
        self.assertEqual(entry["hash"], DAY2["hash"])
        self.assertEqual(entry["root"], "5a938c090541b59a700614af5536528a2d24a75e6f03e9cdc2672e29cb7b2b61")
        self.assertEqual(entry["prev_root"], DAY1["hash"])
        self.assertEqual((entry["count"], entry["first_seq"], entry["last_seq"]), (5, 5, 9))
        self.assertEqual(entry["canonical"], DAY2["canonical"])
        line = witness.line(entry)
        self.assertEqual(line, canonicalize(json.loads(line)) + "\n")

    def test_hash_must_be_sha256_of_the_canonical_text(self):
        bad = dict(DAY1, hash="0" * 64)
        with self.assertRaisesRegex(witness.InvalidRoot, "SHA-256 of the canonical text"):
            witness.entry_from_served(bad)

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
        self.assertIn("witness: root 2026-12-05 18430ecb9bfb", out)
        code, out, _ = self.run_witness(served(DAY1, DAY2))
        self.assertEqual(code, 0)
        self.assertEqual([json.loads(l)["day"] for l in self.lines()], ["2026-12-05", "2026-12-18"])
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
        self.assertEqual(json.loads(self.lines()[1])["day"], "2026-12-18")  # new days are still witnessed
        record = (self.roots / witness.CONFLICTS).read_text(encoding="utf-8")
        self.assertIn(DAY1["hash"], record)
        self.assertIn(rewritten["hash"], record)
        self.assertIn("first seen: 2026-12-07T00:20:00Z", record)
        # The next run fails again but does not repeat the entry.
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


class CommitTests(GitRepoTest):
    def test_each_new_root_is_its_own_commit(self):
        code, _, _ = self.witness_at("2026-12-19T00:20:00Z", DAY1, DAY2)
        self.assertEqual(code, 0)
        subjects = git(self.repo, "log", "--format=%s").splitlines()
        self.assertEqual(subjects[:2], ["witness: root 2026-12-18 d4c3de4ba23e", "witness: root 2026-12-05 18430ecb9bfb"])
        self.assertEqual(git(self.repo, "status", "--porcelain"), "")

    def test_conflict_record_is_committed(self):
        self.witness_at("2026-12-06T00:20:00Z", DAY1)
        code, _, _ = self.witness_at("2026-12-07T00:20:00Z", altered(DAY1, count=4))
        self.assertEqual(code, 1)
        self.assertEqual(git(self.repo, "log", "-1", "--format=%s"), "witness: conflict on 2026-12-05\n")
        self.assertEqual(git(self.repo, "status", "--porcelain"), "")


class RootsCheckTests(GitRepoTest):
    def check(self, now, items=(DAY1, DAY2), ctx=None, proofs=None):
        entries = [witness.entry_from_served(i) for i in items]
        return roots.check_roots(
            entries, witness.load_witnessed(self.roots), roots.witness_times(self.repo), now, ctx=ctx, proofs=proofs
        )

    def statuses(self, report):
        return {name: status for name, status, _ in report.checks}

    def test_on_time_late_and_missing(self):
        self.witness_at("2026-12-06T00:20:00Z", DAY1)  # deadline 2026-12-06T01:00Z
        self.witness_at("2026-12-19T01:30:00Z", DAY2)  # deadline 2026-12-19T01:00Z
        day1, day2 = self.check(datetime.datetime(2026, 12, 20, tzinfo=UTC))
        self.assertEqual(self.statuses(day1)["git witness"], PASS)
        self.assertEqual(self.statuses(day2)["git witness"], FAIL)
        self.assertIn("LATE", dict((n, d) for n, _, d in day2.checks)["git witness"])
        self.assertEqual(self.statuses(day1)["prev_root"], PASS)
        self.assertEqual(self.statuses(day2)["prev_root"], PASS)

    def test_missing_is_pending_before_the_deadline_and_failed_after(self):
        (pending,) = self.check(datetime.datetime(2026, 12, 6, 0, 30, tzinfo=UTC), items=(DAY1,))
        self.assertEqual(self.statuses(pending)["git witness"], PENDING)
        (missing,) = self.check(datetime.datetime(2026, 12, 6, 1, 1, tzinfo=UTC), items=(DAY1,))
        self.assertEqual(self.statuses(missing)["git witness"], FAIL)
        self.assertEqual(missing.verdict, "FAILED")

    def test_commit_time_is_the_first_commit_that_added_the_line(self):
        self.witness_at("2026-12-06T00:20:00Z", DAY1)
        path = self.roots / "2026" / "2026-12.jsonl"
        path.write_text(path.read_text() + "\n")
        git(self.repo, "commit", "-q", "-am", "touch", when="2026-12-09T00:00:00Z")
        when, _sha = roots.witness_times(self.repo)[DAY1["hash"]]
        self.assertEqual(when, datetime.datetime(2026, 12, 6, 0, 20, tzinfo=UTC))

    def test_broken_prev_root_and_conflict_fail(self):
        self.witness_at("2026-12-06T00:20:00Z", DAY1)
        rewritten = altered(DAY1, count=4)
        orphan = altered(DAY2, prev_root="ab" * 32)
        day1, day2 = self.check(datetime.datetime(2026, 12, 6, 0, 30, tzinfo=UTC), items=(rewritten, orphan))
        self.assertEqual(self.statuses(day1)["witnessed line"], FAIL)
        self.assertEqual(self.statuses(day2)["prev_root"], FAIL)

    def test_bitcoin_deadline_without_proofs(self):
        self.witness_at("2026-12-06T00:20:00Z", DAY1)
        ctx = object()  # proofs are null, so nothing reaches the context
        (early,) = self.check(datetime.datetime(2026, 12, 7, tzinfo=UTC), items=(DAY1,), ctx=ctx)
        self.assertEqual(self.statuses(early)["bitcoin"], PENDING)
        (late,) = self.check(datetime.datetime(2026, 12, 8, 0, 1, tzinfo=UTC), items=(DAY1,), ctx=ctx)
        self.assertEqual(self.statuses(late)["bitcoin"], FAIL)

    def test_a_proof_for_another_digest_fails(self):
        from sealverify.proofs import Context

        self.witness_at("2026-12-06T00:20:00Z", DAY1)
        other = (FIXTURES / "proofs" / "seal_4d9bbdb9f959.a.ots").read_bytes()
        import base64

        proofs = {"2026-12-05": {"a": base64.b64encode(other).decode(), "b": "not base64!"}}
        (report,) = self.check(
            datetime.datetime(2026, 12, 7, tzinfo=UTC), items=(DAY1,), ctx=Context(None), proofs=proofs
        )
        self.assertEqual(self.statuses(report)["bitcoin a"], FAIL)
        self.assertEqual(self.statuses(report)["bitcoin b"], FAIL)

    def test_cli_roots_offline(self):
        self.witness_at("2026-12-06T00:20:00Z", DAY1)
        out = io.StringIO()
        code = cli.main(["roots", "--repo", str(self.repo), "--offline"], out=out)
        self.assertEqual(code, 3)  # git witness on time, Bitcoin not checked offline
        self.assertIn("2026-12-05  INCOMPLETE", out.getvalue())
        self.assertIn("[ok  ] git witness: committed 2026-12-06T00:20:00Z", out.getvalue())

    def test_cli_roots_404_is_not_live_yet(self):
        out = io.StringIO()
        code = roots.main(["--repo", str(self.repo)], out=out, feed=FakeFeed(error=NotFound("404")))
        self.assertEqual(code, 3)
        self.assertIn("not live yet", out.getvalue())

    def test_shallow_clone_is_refused(self):
        clone = self.repo / "shallow"
        self.witness_at("2026-12-06T00:20:00Z", DAY1)
        self.witness_at("2026-12-19T00:20:00Z", DAY2)
        subprocess.run(
            ["git", "clone", "-q", "--depth", "1", f"file://{self.repo}", str(clone)], check=True, capture_output=True
        )
        with self.assertRaisesRegex(RuntimeError, "shallow"):
            roots.witness_times(clone)


if __name__ == "__main__":
    unittest.main()
