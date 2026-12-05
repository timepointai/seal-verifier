"""python -m sealverify roots: check each daily root against the log and its witnesses.

For each root it checks:

- the root record: its hash is the SHA-256 of the canonical record, and it is a
  well-formed v2 daily_root (sealv2.validate);
- the log: GET /public/v1/log is read in full, every item is checked against its
  canonical text, the whole chain passes sealv2.verify_chain, and the root
  passes sealv2.verify_roots (it follows the previous root, covers the next
  `count` records, and `first`, `head` and the RFC 6962 `root` match them);
- the witnessed line in roots/ is the served root, and every witnessed day is
  still served;
- the git witness: the commit that first added the line is on GitHub's main
  branch, verified and signed by GitHub (web-flow), and GitHub's time for it is
  no later than D+1 01:00 UTC;
- the line's own OpenTimestamps proofs (roots/YYYY/<day>.a.ots, .b.ots) reach
  Bitcoin by D+3 00:00 UTC, which bounds the witness without trusting GitHub;
- the root's two served proofs reach Bitcoin by D+3 00:00 UTC.

A root is VERIFIED only when every one of these passes; anything not checked
yet makes it INCOMPLETE.
"""

import argparse
import base64
import datetime
import json
import pathlib
import subprocess
import sys

from . import sealv2
from .feed import DEFAULT_BASE, Feed, FeedError
from .jcs import load_json
from .verify import FAIL, PASS, PENDING, SKIPPED, UNAVAILABLE
from .witness import (
    ROOTS_DIR,
    InvalidRoot,
    entry_from_served,
    fetch,
    line_digest,
    load_witnessed,
    stamp_paths,
)

UTC = datetime.timezone.utc
GIT_DEADLINE = datetime.timedelta(days=1, hours=1)
BITCOIN_DEADLINE = datetime.timedelta(days=3)
# Bitcoin block timestamps may run up to about two hours ahead of real time.
BLOCK_TIME_TOLERANCE = datetime.timedelta(hours=2)
COMMIT_MARK = "witness-commit "
DEFAULT_GITHUB_REPO = "timepointai/seal-verifier"


class RootReport:
    def __init__(self, day, digest):
        self.day = day
        self.hash = digest
        self.checks = []

    def add(self, name, status, detail):
        self.checks.append((name, status, detail))

    @property
    def verdict(self):
        statuses = {status for _name, status, _detail in self.checks}
        if FAIL in statuses:
            return "FAILED"
        if statuses <= {PASS}:
            return "VERIFIED"
        return "INCOMPLETE"

    def as_dict(self):
        return {
            "day": self.day,
            "hash": self.hash,
            "verdict": self.verdict,
            "checks": [{"name": n, "status": s, "detail": d} for n, s, d in self.checks],
        }


def day_start(day):
    return datetime.datetime.combine(datetime.date.fromisoformat(day), datetime.time(), UTC)


def _z(moment):
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def witness_commits(repo):
    """root hash -> (local commit time, commit sha) of the earliest commit that added its line under roots/."""
    repo = pathlib.Path(repo)
    shallow = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--is-shallow-repository"], capture_output=True, text=True, check=True
    ).stdout.strip()
    if shallow == "true":
        raise RuntimeError(f"{repo} is a shallow clone; the witness needs the full history (git fetch --unshallow)")
    log = subprocess.run(
        ["git", "-C", str(repo), "log", "--reverse", "--no-renames", "--no-color", "--unified=0",
         f"--format={COMMIT_MARK}%H %cI", "--", f"{ROOTS_DIR}/"],
        capture_output=True, text=True, check=True,
    ).stdout
    return parse_log(log)


# Kept for callers of the first version.
witness_times = witness_commits


def parse_log(log):
    times = {}
    current = None
    for text in log.splitlines():
        if text.startswith(COMMIT_MARK):
            sha, stamp = text[len(COMMIT_MARK):].split(" ", 1)
            current = (datetime.datetime.fromisoformat(stamp).astimezone(UTC), sha)
        elif text.startswith("+{") and current is not None:
            try:
                digest = json.loads(text[1:]).get("hash")
            except ValueError:
                continue
            if isinstance(digest, str):
                times.setdefault(digest, current)
    return times


def check_record(report, entry):
    try:
        record = load_json(entry["canonical"])
        digest = sealv2.record_hash(record)
    except ValueError as error:
        report.add("root record", FAIL, f"not a valid v2 daily_root: {error}")
        return None
    if digest != entry["hash"] or record.get("kind") != "daily_root":
        report.add("root record", FAIL, "hash is not the SHA-256 of the canonical daily_root record")
        return None
    report.add("root record", PASS, "a well-formed daily_root; hash is SHA-256 of its RFC 8785 canonical form")
    return record


def check_log(report, number, root_records, entry, chain):
    """chain: ("ok", Chain) | ("missing", None) | ("unavailable", msg) | ("failed", msg) | ("skipped", msg)."""
    state, value = chain
    if state == "skipped":
        report.add("log", SKIPPED, value)
        return
    if state == "unavailable":
        report.add("log", UNAVAILABLE, f"could not read the log: {value}")
        return
    if state == "missing":
        report.add("log", UNAVAILABLE, "the log (/public/v1/log) is not served, so the root's coverage is unchecked")
        return
    if state == "failed":
        report.add("log", FAIL, f"the log does not verify: {value}")
        return
    if any(r is None for r in root_records[: number + 1]):
        report.add("log", FAIL, "an earlier root record is invalid")
        return
    try:
        end = sealv2.verify_roots(root_records[: number + 1], value.records)
    except sealv2.SchemaError as error:
        report.add("log", FAIL, f"the root does not match the log: {error}")
        return
    start = end - root_records[number]["count"]
    if (entry.get("first_seq"), entry.get("last_seq")) != (start, end - 1):
        report.add("log", FAIL, f"served first_seq/last_seq {entry.get('first_seq')}/{entry.get('last_seq')}, the root covers {start}/{end - 1}")
        return
    report.add("log", PASS, f"covers log records {start} to {end - 1}; first, head, count and the RFC 6962 root match; "
               f"the chain of {len(value.hashes)} records verifies from the genesis")


def check_git(report, local, github, now, github_repo):
    deadline = day_start(report.day) + GIT_DEADLINE
    seen = local.get(report.hash)
    if seen is None:
        if now > deadline:
            report.add("git witness", FAIL, f"MISSING: not in any commit under {ROOTS_DIR}/; deadline was {_z(deadline)}")
        else:
            report.add("git witness", PENDING, f"not committed yet; deadline {_z(deadline)}")
        return
    local_time, sha = seen
    state, commits = github
    if state != "ok":
        report.add("git witness", UNAVAILABLE,
                   f"commit {sha[:12]} not checked on GitHub ({commits}); its local date {_z(local_time)} is the pusher's claim")
        return
    commit = commits.get(sha)
    if commit is None:
        report.add("git witness", FAIL, f"commit {sha[:12]} is not on {github_repo} main (as GitHub reports it)")
        return
    if not commit.signed_by_github:
        report.add("git witness", FAIL,
                   f"commit {sha[:12]} is not signed by GitHub (verified={commit.verified}, reason={commit.reason!r}, "
                   f"committer login {commit.login!r}): its date is the pusher's claim")
        return
    when = commit.time
    if when is None:
        report.add("git witness", FAIL, f"GitHub reports no time for commit {sha[:12]}")
    elif when > deadline:
        report.add("git witness", FAIL, f"LATE: GitHub committed {sha[:12]} at {_z(when)}, deadline {_z(deadline)}")
    else:
        report.add("git witness", PASS, f"GitHub-signed commit {sha[:12]} at {_z(when)}, deadline {_z(deadline)}")


def _bitcoin_check(report, name, raw, digest, ctx, deadline, now):
    from .proofs import check_proof_bytes

    status, detail, block = check_proof_bytes(raw, digest, ctx)
    if status == PASS and block is not None and block.time_utc > deadline + BLOCK_TIME_TOLERANCE:
        status, detail = FAIL, f"LATE: {detail}; deadline {_z(deadline)}"
    elif status == PENDING and now > deadline:
        status, detail = FAIL, f"not in a Bitcoin block by the deadline {_z(deadline)}: {detail}"
    report.add(name, status, detail)


def check_line_stamps(report, roots_dir, held, ctx, now):
    """The witnessed line's own Bitcoin proofs: they bound the witness without trusting GitHub."""
    deadline = day_start(report.day) + BITCOIN_DEADLINE
    if held is None:
        return
    if ctx is None:
        report.add("witness line on Bitcoin", SKIPPED, "not checked")
        return
    digest = line_digest(held)
    paths = stamp_paths(roots_dir, report.day)
    if not any(p.exists() for p in paths.values()):
        if now > deadline:
            report.add("witness line on Bitcoin", FAIL, f"no proof of the witnessed line by {_z(deadline)}")
        else:
            report.add("witness line on Bitcoin", PENDING, f"no proof of the witnessed line yet; deadline {_z(deadline)}")
        return
    raws = {}
    for name, path in paths.items():
        if not path.exists():
            report.add(f"witness line {name}", PENDING if now <= deadline else FAIL, f"{path.name} missing")
            continue
        raws[name] = path.read_bytes()
    if len(raws) == 2 and raws["a"] == raws["b"]:
        report.add("witness line proofs", FAIL, "the two proofs are the same bytes")
        return
    for name, raw in raws.items():
        _bitcoin_check(report, f"witness line {name}", raw, digest, ctx, deadline, now)


def check_bitcoin(report, proofs, ctx, now):
    deadline = day_start(report.day) + BITCOIN_DEADLINE
    if ctx is None:
        report.add("root on Bitcoin", SKIPPED, "served proofs not checked (--offline)")
        return
    if not proofs:
        if now > deadline:
            report.add("root on Bitcoin", FAIL, f"no proofs served; deadline was {_z(deadline)}")
        else:
            report.add("root on Bitcoin", PENDING, f"proofs not served yet; deadline {_z(deadline)}")
        return
    digest = bytes.fromhex(report.hash)
    raws = {}
    for name in ("a", "b"):
        encoded = proofs.get(name) if isinstance(proofs, dict) else None
        try:
            raws[name] = base64.b64decode(encoded or "", validate=True)
        except ValueError:
            report.add(f"root proof {name}", FAIL, "proof is not base64")
    if len(raws) == 2 and raws["a"] == raws["b"]:
        report.add("root proofs", FAIL, "proofs a and b are the same bytes; the two calendar proofs must differ")
        return
    for name, raw in raws.items():
        _bitcoin_check(report, f"root proof {name}", raw, digest, ctx, deadline, now)


def check_roots(entries, witnessed, local, now, ctx=None, proofs=None, chain=("skipped", "not read"),
                github=("unavailable", "not asked"), roots_dir=None, github_repo=DEFAULT_GITHUB_REPO, served=True):
    """One RootReport per root, in day order."""
    reports = []
    entries = sorted(entries, key=lambda e: e["day"])
    root_records = []
    for entry in entries:
        report = RootReport(entry["day"], entry["hash"])
        root_records.append(check_record(report, entry))
        reports.append(report)
    for number, (entry, report) in enumerate(zip(entries, reports)):
        check_log(report, number, root_records, entry, chain)
        held = witnessed.get(entry["day"])
        if held is not None and held["hash"] != entry["hash"]:
            report.add("witnessed line", FAIL, f"CONFLICT: the witness holds {held['hash']} for this day")
            held = None
        check_git(report, local, github, now, github_repo)
        if roots_dir is not None:
            check_line_stamps(report, roots_dir, held, ctx, now)
        if served:
            check_bitcoin(report, (proofs or {}).get(entry["day"]), ctx, now)
    if served:
        served_days = {e["day"] for e in entries}
        for day, held in sorted(witnessed.items()):
            if day not in served_days:
                report = RootReport(day, held["hash"])
                report.add("served", FAIL, "witnessed root is no longer served")
                reports.append(report)
    return reports


def print_report(report, out):
    from .cli import MARK

    out.write(f"{report.day}  {report.verdict}  {report.hash}\n")
    for name, status, detail in report.checks:
        out.write(f"  [{MARK.get(status, status)}] {name}: {detail}\n")
    out.write("\n")


def main(argv, out=sys.stdout, feed=None, ctx=None, now=None, github=None):
    parser = argparse.ArgumentParser(
        prog="python -m sealverify roots",
        description="Check Timepoint's daily seal-log roots against the log, the git witness (by D+1 01:00Z) and Bitcoin (by D+3 00:00Z).",
    )
    parser.add_argument("--repo", default=".", help="a full clone of timepointai/seal-verifier (default: current directory)")
    parser.add_argument("--base", default=DEFAULT_BASE, help=f"public API base URL (default {DEFAULT_BASE})")
    parser.add_argument("--github-repo", default=DEFAULT_GITHUB_REPO, help=f"the witness repository on GitHub (default {DEFAULT_GITHUB_REPO})")
    parser.add_argument("--offline", action="store_true", help="do not read Timepoint's server: check the witnessed lines only")
    parser.add_argument("--no-github", action="store_true", help="do not ask the GitHub API (the git witness is then unchecked)")
    parser.add_argument("--no-bitcoin", action="store_true", help="do not fetch Bitcoin block headers from public explorers")
    parser.add_argument("--upgrade", action="store_true", help="ask the calendars to complete pending proofs")
    parser.add_argument("--json", action="store_true", help="print one JSON report per root")
    args = parser.parse_args(argv)
    now = now or datetime.datetime.now(UTC)
    repo = pathlib.Path(args.repo)

    try:
        witnessed = load_witnessed(repo / ROOTS_DIR)
        local = witness_commits(repo)
    except (RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    feed = feed or Feed(args.base)
    if ctx is None:
        from .bitcoin import ExplorerHeaders
        from .proofs import Context

        ctx = Context(feed, headers=None if args.no_bitcoin else ExplorerHeaders(), upgrade=args.upgrade)

    if args.no_github:
        gh_state = ("unavailable", "--no-github")
    else:
        from .github import GitHub, GitHubError

        try:
            gh_state = ("ok", (github or GitHub()).commits(args.github_repo))
        except GitHubError as error:
            gh_state = ("unavailable", str(error))

    if args.offline:
        entries, proofs, chain = list(witnessed.values()), None, ("skipped", "--offline: the log was not read")
    else:
        try:
            items = fetch(feed)
        except FeedError as error:
            print(f"error: could not read the roots: {error}", file=sys.stderr)
            return 2
        if items is None:
            out.write("the log is not live yet (/public/v1/log/roots is 404); nothing to check\n")
            return 3
        try:
            entries = [entry_from_served(item) for item in items]
        except InvalidRoot as error:
            out.write(f"FAILED: invalid served root: {error}\n")
            return 1
        proofs = {item["day"]: item.get("proofs") for item in items}
        from .log import LogError, load_chain

        try:
            loaded = load_chain(feed)
            chain = ("missing", None) if loaded is None else ("ok", loaded)
        except FeedError as error:
            chain = ("unavailable", str(error))
        except (LogError, ValueError) as error:
            chain = ("failed", str(error))

    reports = check_roots(
        entries, witnessed, local, now, ctx=ctx, proofs=proofs, chain=chain, github=gh_state,
        roots_dir=repo / ROOTS_DIR, github_repo=args.github_repo, served=not args.offline,
    )
    for report in reports:
        if args.json:
            out.write(json.dumps(report.as_dict()) + "\n")
        else:
            print_report(report, out)
    verdicts = [r.verdict for r in reports]
    if not args.json:
        out.write(
            f"{len(reports)} roots: {verdicts.count('VERIFIED')} verified, "
            f"{verdicts.count('INCOMPLETE')} incomplete, {verdicts.count('FAILED')} failed\n"
        )
    if "FAILED" in verdicts:
        return 1
    if "INCOMPLETE" in verdicts or not reports:
        return 3
    return 0
