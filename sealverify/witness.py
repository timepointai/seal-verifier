"""Git witness for Timepoint's daily seal-log roots (standard library only).

python -m sealverify.witness [--repo DIR] [--base URL] [--commit]

Fetches GET /public/v1/log/roots and, for each daily root not yet in the repo,
appends one canonical JSON line to roots/YYYY/YYYY-MM.jsonl. With --commit,
each new root is its own git commit, "witness: root <day> <hash12>", so the
commit time is the time this witness first saw that root.

Existing lines are never rewritten or deleted. If the server serves a
different root for a day already witnessed, or stops serving a witnessed day,
the difference is recorded in roots/CONFLICTS.md and the run exits 1.

A 404 means the log is not live yet: exit 0, nothing written.

Exit codes: 0 ok (or not live yet), 1 conflict or an invalid served root,
2 the endpoint could not be read.
"""

import argparse
import datetime
import hashlib
import json
import pathlib
import re
import subprocess
import sys

from .feed import DEFAULT_BASE, Feed, FeedError, NotFound
from .jcs import CanonicalizationError, canonicalize, load_json

ROOTS_PATH = "/public/v1/log/roots"
ROOTS_DIR = "roots"
CONFLICTS = "CONFLICTS.md"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
DAY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# The witnessed line, in this key order before canonicalization (JCS sorts them anyway).
FIELDS = ("day", "root", "hash", "prev_root", "first", "head", "count", "first_seq", "last_seq", "canonical")


class InvalidRoot(ValueError):
    """A served root that does not check out against its own canonical text."""


def entry_from_served(item):
    """The line to witness for one served root, after checking it is self-consistent."""
    if not isinstance(item, dict):
        raise InvalidRoot(f"served root is not an object: {item!r}")
    day = item.get("day")
    digest = item.get("hash")
    canonical = item.get("canonical")
    if not isinstance(day, str) or not DAY.match(day):
        raise InvalidRoot(f"day is not YYYY-MM-DD: {day!r}")
    try:
        datetime.date.fromisoformat(day)
    except ValueError as error:
        raise InvalidRoot(f"{day}: not a calendar day") from error
    if not isinstance(digest, str) or not HEX64.match(digest):
        raise InvalidRoot(f"{day}: hash is not 64 lowercase hex: {digest!r}")
    if not isinstance(canonical, str):
        raise InvalidRoot(f"{day}: canonical text missing")
    actual = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    if actual != digest:
        raise InvalidRoot(f"{day}: SHA-256 of the canonical text is {actual}, served hash is {digest}")
    try:
        record = load_json(canonical)
        if canonicalize(record) != canonical:
            raise InvalidRoot(f"{day}: canonical text is not RFC 8785 canonical JSON")
    except (ValueError, CanonicalizationError) as error:
        if isinstance(error, InvalidRoot):
            raise
        raise InvalidRoot(f"{day}: canonical text is not valid JSON: {error}") from error
    if not isinstance(record, dict) or record.get("kind") != "daily_root" or record.get("v") != 2:
        raise InvalidRoot(f"{day}: canonical record is not a v2 daily_root")
    if record.get("day") != day:
        raise InvalidRoot(f"{day}: canonical record's day is {record.get('day')!r}")
    entry = {
        "day": day,
        "root": record.get("root"),
        "hash": digest,
        "prev_root": record.get("prev_root"),
        "first": record.get("first"),
        "head": record.get("head"),
        "count": record.get("count"),
        "first_seq": item.get("first_seq"),
        "last_seq": item.get("last_seq"),
        "canonical": canonical,
    }
    return entry


def line(entry):
    return canonicalize({key: entry.get(key) for key in FIELDS}) + "\n"


def month_file(roots_dir, day):
    return pathlib.Path(roots_dir) / day[:4] / f"{day[:7]}.jsonl"


def load_witnessed(roots_dir):
    """day -> witnessed entry, from every roots/YYYY/YYYY-MM.jsonl. The first line for a day wins."""
    witnessed = {}
    for path in sorted(pathlib.Path(roots_dir).glob("*/*.jsonl")):
        for number, text in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not text.strip():
                continue
            try:
                entry = json.loads(text)
            except ValueError as error:
                raise ValueError(f"{path}:{number}: not JSON") from error
            witnessed.setdefault(entry["day"], entry)
    return witnessed


def plan(entries, witnessed):
    """(new entries in day order, conflicts) for served entries against what the repo holds."""
    served = {}
    for entry in entries:
        if entry["day"] in served and served[entry["day"]]["hash"] != entry["hash"]:
            raise InvalidRoot(f"{entry['day']}: served twice with different hashes")
        served[entry["day"]] = entry
    new = []
    conflicts = []
    for day, entry in sorted(served.items()):
        held = witnessed.get(day)
        if held is None:
            new.append(entry)
        elif held["hash"] != entry["hash"]:
            conflicts.append({"day": day, "witnessed": held["hash"], "served": entry["hash"], "canonical": entry["canonical"]})
    for day, held in sorted(witnessed.items()):
        if day not in served:
            conflicts.append({"day": day, "witnessed": held["hash"], "served": None, "canonical": None})
    return new, conflicts


def append(roots_dir, entry):
    path = month_file(roots_dir, entry["day"])
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8", newline="\n") as handle:
        handle.write(line(entry))
    return path


def _marker(conflict):
    return f"<!-- conflict day={conflict['day']} witnessed={conflict['witnessed']} served={conflict['served'] or 'none'} -->"


def record_conflicts(roots_dir, conflicts, now):
    """Append each conflict not already recorded to roots/CONFLICTS.md. Returns True when the file changed."""
    path = pathlib.Path(roots_dir) / CONFLICTS
    existing = path.read_text(encoding="utf-8") if path.exists() else ""
    fresh = [c for c in conflicts if _marker(c) not in existing]
    if not fresh:
        return False
    parts = []
    if not existing:
        parts.append(
            "# Conflicts\n\n"
            "Each entry is a day whose root the server served differently from the root this repository\n"
            "had already witnessed, or stopped serving. Witnessed lines are never changed; this file is\n"
            "the record of the difference. A daily root is immutable, so any entry here needs an explanation.\n"
        )
    for conflict in fresh:
        served = conflict["served"] or "not served any more"
        parts.append(
            f"\n## {conflict['day']}\n\n{_marker(conflict)}\n\n"
            f"- first seen: {now:%Y-%m-%dT%H:%M:%SZ}\n"
            f"- witnessed hash: `{conflict['witnessed']}`\n"
            f"- served hash: `{served}`\n"
        )
        if conflict["canonical"]:
            parts.append(f"- served canonical: `{conflict['canonical']}`\n")
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8", newline="\n") as handle:
        handle.write("".join(parts))
    return True


def fetch(feed):
    """The served list of roots, or None when the endpoint is 404 (log not live yet)."""
    try:
        body = feed.get_json(ROOTS_PATH)
    except NotFound:
        return None
    if not isinstance(body, dict) or not isinstance(body.get("items"), list):
        raise FeedError(f"{ROOTS_PATH}: response is not {{items: [...]}}")
    return body["items"]


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True)


def run(feed, repo, commit=False, now=None, out=sys.stdout, err=sys.stderr):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    repo = pathlib.Path(repo)
    roots_dir = repo / ROOTS_DIR
    try:
        items = fetch(feed)
    except FeedError as error:
        print(f"error: {error}", file=err)
        return 2
    if items is None:
        print(f"{ROOTS_PATH}: 404, the log is not live yet; nothing to witness", file=out)
        return 0
    try:
        entries = [entry_from_served(item) for item in items]
        new, conflicts = plan(entries, load_witnessed(roots_dir))
    except InvalidRoot as error:
        print(f"::error::invalid served root, nothing witnessed: {error}", file=err)
        return 1

    for entry in new:
        path = append(roots_dir, entry)
        message = f"witness: root {entry['day']} {entry['hash'][:12]}"
        if commit:
            git(repo, "add", str(path.relative_to(repo)))
            git(repo, "commit", "-q", "-m", message)
        print(message, file=out)

    if conflicts:
        if record_conflicts(roots_dir, conflicts, now) and commit:
            git(repo, "add", f"{ROOTS_DIR}/{CONFLICTS}")
            days = ", ".join(c["day"] for c in conflicts)
            git(repo, "commit", "-q", "-m", f"witness: conflict on {days}")
        for c in conflicts:
            print(
                f"::error::CONFLICT {c['day']}: witnessed {c['witnessed']}, server now serves "
                f"{c['served'] or 'nothing for that day'}. The witnessed line is kept; see {ROOTS_DIR}/{CONFLICTS}.",
                file=err,
            )
        return 1
    if not new:
        print(f"{len(entries)} roots served, all already witnessed", file=out)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m sealverify.witness", description=__doc__.split("\n\n")[0])
    parser.add_argument("--repo", default=".", help="the witness repository (default: current directory)")
    parser.add_argument("--base", default=DEFAULT_BASE, help=f"public API base URL (default {DEFAULT_BASE})")
    parser.add_argument("--commit", action="store_true", help="git commit each new root (and any conflict record)")
    args = parser.parse_args(argv)
    return run(Feed(args.base), args.repo, commit=args.commit)


if __name__ == "__main__":
    sys.exit(main())
