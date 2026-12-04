"""python -m sealverify roots: check each daily root against its two witnesses.

- Git (fast witness): day D's root hash must be in a commit of the witness
  repository by D+1 01:00 UTC. The time is the committer time of the earliest
  commit that added the root's line under roots/ (`git log --format=%cI -- roots/`).
- Bitcoin (slow witness): both OpenTimestamps proofs of the root record's hash
  must reach a Bitcoin block by D+3 00:00 UTC.

It also checks each served root against its canonical text, the prev_root links
and that every witnessed day is still served with the same hash.
"""

import argparse
import base64
import datetime
import json
import pathlib
import subprocess
import sys

from .feed import DEFAULT_BASE, Feed, FeedError
from .jcs import load_json
from .v2 import record_hash
from .verify import FAIL, PASS, PENDING, SKIPPED, UNAVAILABLE
from .witness import ROOTS_DIR, InvalidRoot, entry_from_served, fetch, load_witnessed

UTC = datetime.timezone.utc
GIT_DEADLINE = datetime.timedelta(days=1, hours=1)
BITCOIN_DEADLINE = datetime.timedelta(days=3)
# Bitcoin block timestamps may run up to about two hours ahead of real time.
BLOCK_TIME_TOLERANCE = datetime.timedelta(hours=2)
COMMIT_MARK = "witness-commit "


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
        if statuses & {PENDING, UNAVAILABLE, SKIPPED}:
            return "INCOMPLETE"
        return "VERIFIED"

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


def witness_times(repo):
    """root hash -> (commit time, commit sha) of the earliest commit that added its line under roots/."""
    repo = pathlib.Path(repo)
    shallow = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--is-shallow-repository"], capture_output=True, text=True, check=True
    ).stdout.strip()
    if shallow == "true":
        raise RuntimeError(f"{repo} is a shallow clone; commit times need the full history (git fetch --unshallow)")
    log = subprocess.run(
        ["git", "-C", str(repo), "log", "--reverse", "--no-renames", "--no-color", "--unified=0",
         f"--format={COMMIT_MARK}%H %cI", "--", f"{ROOTS_DIR}/"],
        capture_output=True, text=True, check=True,
    ).stdout
    return parse_log(log)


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


def check_git(report, times, now):
    deadline = day_start(report.day) + GIT_DEADLINE
    seen = times.get(report.hash)
    if seen is None:
        if now > deadline:
            report.add("git witness", FAIL, f"MISSING: not in any commit under {ROOTS_DIR}/; deadline was {_z(deadline)}")
        else:
            report.add("git witness", PENDING, f"not committed yet; deadline {_z(deadline)}")
        return
    when, sha = seen
    if when > deadline:
        report.add("git witness", FAIL, f"LATE: first committed {_z(when)} ({sha[:12]}), deadline {_z(deadline)}")
    else:
        report.add("git witness", PASS, f"committed {_z(when)} ({sha[:12]}), deadline {_z(deadline)}")


def check_bitcoin(report, proofs, ctx, now):
    deadline = day_start(report.day) + BITCOIN_DEADLINE
    if ctx is None:
        report.add("bitcoin", SKIPPED, "proofs not checked (--offline)")
        return
    if not proofs:
        if now > deadline:
            report.add("bitcoin", FAIL, f"no proofs served; deadline was {_z(deadline)}")
        else:
            report.add("bitcoin", PENDING, f"proofs not served yet; deadline {_z(deadline)}")
        return
    from .proofs import check_proof_bytes

    digest = bytes.fromhex(report.hash)
    for name in ("a", "b"):
        encoded = proofs.get(name) if isinstance(proofs, dict) else None
        try:
            raw = base64.b64decode(encoded or "", validate=True)
        except ValueError:
            report.add(f"bitcoin {name}", FAIL, "proof is not base64")
            continue
        status, detail, block = check_proof_bytes(raw, digest, ctx)
        if status == PASS and block is not None and block.time_utc > deadline + BLOCK_TIME_TOLERANCE:
            status, detail = FAIL, f"LATE: {detail}; deadline {_z(deadline)}"
        elif status == PENDING and now > deadline:
            status, detail = FAIL, f"not in a Bitcoin block by the deadline {_z(deadline)}: {detail}"
        report.add(f"bitcoin {name}", status, detail)


def check_roots(entries, witnessed, times, now, ctx=None, proofs=None):
    """One RootReport per root, in day order. `proofs` maps day -> served {"a","b"} (None offline)."""
    reports = []
    previous = None
    served_days = set()
    for entry in sorted(entries, key=lambda e: e["day"]):
        report = RootReport(entry["day"], entry["hash"])
        served_days.add(entry["day"])
        if record_hash(load_json(entry["canonical"])) == entry["hash"]:
            report.add("record hash", PASS, "hash is SHA-256 of the RFC 8785 canonical root record")
        else:
            report.add("record hash", FAIL, "hash is not the SHA-256 of the canonical root record")
        expected = previous["hash"] if previous else None
        if entry["prev_root"] != expected:
            report.add("prev_root", FAIL, f"prev_root is {entry['prev_root']!r}, the previous root's hash is {expected!r}")
        else:
            report.add("prev_root", PASS, "links to the previous root" if expected else "first root (prev_root null)")
        held = witnessed.get(entry["day"])
        if held is not None and held["hash"] != entry["hash"]:
            report.add("witnessed line", FAIL, f"CONFLICT: the witness holds {held['hash']} for this day")
        check_git(report, times, now)
        check_bitcoin(report, (proofs or {}).get(entry["day"]), ctx, now)
        reports.append(report)
        previous = entry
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


def main(argv, out=sys.stdout, feed=None, ctx=None, now=None):
    parser = argparse.ArgumentParser(
        prog="python -m sealverify roots",
        description="Check Timepoint's daily seal-log roots against the git witness (by D+1 01:00Z) and Bitcoin (by D+3 00:00Z).",
    )
    parser.add_argument("--repo", default=".", help="a full clone of timepointai/seal-verifier (default: current directory)")
    parser.add_argument("--base", default=DEFAULT_BASE, help=f"public API base URL (default {DEFAULT_BASE})")
    parser.add_argument("--offline", action="store_true", help="check the witnessed lines only; do not read the server")
    parser.add_argument("--no-bitcoin", action="store_true", help="do not fetch Bitcoin block headers from public explorers")
    parser.add_argument("--json", action="store_true", help="print one JSON report per root")
    args = parser.parse_args(argv)
    now = now or datetime.datetime.now(UTC)
    repo = pathlib.Path(args.repo)

    try:
        witnessed = load_witnessed(repo / ROOTS_DIR)
        times = witness_times(repo)
    except (RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    if args.offline:
        entries, proofs = list(witnessed.values()), None
    else:
        feed = feed or Feed(args.base)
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
        if ctx is None:
            from .bitcoin import ExplorerHeaders
            from .proofs import Context

            ctx = Context(feed, headers=None if args.no_bitcoin else ExplorerHeaders())

    reports = check_roots(entries, witnessed, times, now, ctx=None if args.offline else ctx, proofs=proofs)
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
