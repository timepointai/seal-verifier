"""Git witness for Timepoint's daily seal-log roots.

python -m sealverify.witness [prepare] [--repo DIR] [--base URL] [--plan FILE] [--commit] [--no-stamp]
python -m sealverify.witness publish --plan FILE --github-repo OWNER/NAME [--branch main]

prepare (no credentials) fetches GET /public/v1/log/roots and, for each daily
root not yet in the repo, appends one canonical JSON line to
roots/YYYY/YYYY-MM.jsonl and stamps that line on two OpenTimestamps calendars
(roots/YYYY/<day>.a.ots and .b.ots, over SHA-256 of the line without its
newline). It also stamps lines that missed a calendar and upgrades pending
proofs. It writes the commits to make, with their exact file bytes, to --plan.

publish (GITHUB_TOKEN in the environment) creates those commits through the
GitHub API, one per root, "witness: root <day> <hash12>". GitHub writes, dates
and signs them (web-flow), so their time is GitHub's, not the pusher's.

Existing lines are never rewritten or deleted. If the server serves a
different root for a day already witnessed, or stops serving a witnessed day,
the difference is recorded in roots/CONFLICTS.md and the run exits 1.

A 404 means the log is not live yet: exit 0, nothing written.

Exit codes: 0 ok (or not live yet), 1 conflict or an invalid served root,
2 the endpoint could not be read (or, for publish, a commit failed).
"""

import argparse
import base64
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
CALENDARS = {"a": "https://a.pool.opentimestamps.org", "b": "https://b.pool.opentimestamps.org"}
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


def line_digest(entry):
    """What the witness stamps on Bitcoin for a line: SHA-256 of the line's canonical JSON (no newline)."""
    return hashlib.sha256(line(entry).rstrip("\n").encode("utf-8")).digest()


def stamp_paths(roots_dir, day):
    folder = pathlib.Path(roots_dir) / day[:4]
    return {name: folder / f"{day}.{name}.ots" for name in CALENDARS}


def calendar_stamper(digest, timeout=30):
    """Submit a digest to both calendars; {name: detached proof bytes} for the ones that answered."""
    from opentimestamps.calendar import RemoteCalendar

    from .otsproof import detached_bytes

    proofs = {}
    for name, uri in CALENDARS.items():
        try:
            proofs[name] = detached_bytes(digest, RemoteCalendar(uri).submit(digest, timeout=timeout))
        except Exception as error:  # one calendar down must not stop the witness
            print(f"warning: calendar {uri} did not stamp: {error}", file=sys.stderr)
    return proofs


def calendar_upgrader(raw, digest):
    """Upgraded proof bytes when a calendar has more to give, else None."""
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation

    from .otsproof import detached_bytes, fetch_calendar, load_timestamp, upgrade_timestamp

    timestamp = load_timestamp(raw, digest)
    if any(isinstance(a, BitcoinBlockHeaderAttestation) for _m, a in timestamp.all_attestations()):
        return None
    try:
        changed = upgrade_timestamp(timestamp, fetch_calendar)
    except Exception as error:
        print(f"warning: upgrade failed: {error}", file=sys.stderr)
        return None
    return detached_bytes(digest, timestamp) if changed else None


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True)


class Commits:
    """The commits a run makes, each with the exact bytes of its files at that point."""

    def __init__(self, repo):
        self.repo = pathlib.Path(repo)
        self.items = []

    def add(self, message, paths):
        files = {}
        for path in paths:
            relative = pathlib.Path(path).resolve().relative_to(self.repo.resolve()).as_posix()
            files[relative] = base64.b64encode(pathlib.Path(path).read_bytes()).decode("ascii")
        self.items.append({"message": message, "files": files})

    def commit_locally(self):
        for item in self.items:
            for path, content in item["files"].items():
                (self.repo / path).write_bytes(base64.b64decode(content))
            git(self.repo, "add", *item["files"])
            git(self.repo, "commit", "-q", "-m", item["message"])


def _stamp(roots_dir, entry, stamper):
    written = []
    proofs = stamper(line_digest(entry))
    for name, path in stamp_paths(roots_dir, entry["day"]).items():
        if name in proofs and not path.exists():
            path.write_bytes(proofs[name])
            written.append(path)
    return written


def run(feed, repo, commit=False, now=None, out=sys.stdout, err=sys.stderr, stamper=None, upgrader=None, plan_path=None):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    repo = pathlib.Path(repo)
    roots_dir = repo / ROOTS_DIR
    commits = Commits(repo)
    fresh = set()
    try:
        items = fetch(feed)
    except FeedError as error:
        print(f"error: {error}", file=err)
        return 2
    if items is None:
        print(f"{ROOTS_PATH}: 404, the log is not live yet; nothing to witness", file=out)
        code = 0
    else:
        try:
            entries = [entry_from_served(item) for item in items]
            witnessed = load_witnessed(roots_dir)
            new, conflicts = plan(entries, witnessed)
        except InvalidRoot as error:
            print(f"::error::invalid served root, nothing witnessed: {error}", file=err)
            return 1
        for entry in new:
            path = append(roots_dir, entry)
            stamps = _stamp(roots_dir, entry, stamper) if stamper else []
            message = f"witness: root {entry['day']} {entry['hash'][:12]}"
            commits.add(message, [path, *stamps])
            fresh.add(entry["day"])
            print(message, file=out)
        code = 0
        if conflicts:
            if record_conflicts(roots_dir, conflicts, now):
                commits.add(f"witness: conflict on {', '.join(c['day'] for c in conflicts)}", [roots_dir / CONFLICTS])
            for c in conflicts:
                print(
                    f"::error::CONFLICT {c['day']}: witnessed {c['witnessed']}, server now serves "
                    f"{c['served'] or 'nothing for that day'}. The witnessed line is kept; see {ROOTS_DIR}/{CONFLICTS}.",
                    file=err,
                )
            code = 1
        elif not new:
            print(f"{len(entries)} roots served, all already witnessed", file=out)

    # Lines witnessed earlier: stamp any that missed a calendar, upgrade pending proofs.
    held = load_witnessed(roots_dir) if roots_dir.exists() else {}
    for day, entry in sorted(held.items()):
        if day in fresh:
            continue
        changed = []
        if stamper:
            changed += _stamp(roots_dir, entry, stamper) if not all(p.exists() for p in stamp_paths(roots_dir, day).values()) else []
        if upgrader:
            for path in stamp_paths(roots_dir, day).values():
                if path.exists():
                    upgraded = upgrader(path.read_bytes(), line_digest(entry))
                    if upgraded:
                        path.write_bytes(upgraded)
                        changed.append(path)
        if changed:
            commits.add(f"witness: proofs {day}", changed)
            print(f"witness: proofs {day}", file=out)

    if commit:
        commits.commit_locally()
    if plan_path:
        pathlib.Path(plan_path).write_text(json.dumps(commits.items), encoding="utf-8")
    return code


def publish(repo, plan_path, github_repo, branch="main", github=None, out=sys.stdout, err=sys.stderr):
    """Create the planned commits through the GitHub API, each on top of the last, starting at the checkout's HEAD."""
    from .github import GitHub, GitHubError

    items = json.loads(pathlib.Path(plan_path).read_text(encoding="utf-8")) if pathlib.Path(plan_path).exists() else []
    if not items:
        print("nothing to commit", file=out)
        return 0
    github = github or GitHub()
    head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    for item in items:
        files = {path: base64.b64decode(content) for path, content in item["files"].items()}
        try:
            head = github.create_commit(github_repo, branch, head, item["message"], files)
        except GitHubError as error:
            print(f"::error::could not commit {item['message']!r}: {error}", file=err)
            return 2
        print(f"{item['message']}: {head}", file=out)
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    command = argv.pop(0) if argv and argv[0] in ("prepare", "publish") else "prepare"
    parser = argparse.ArgumentParser(prog=f"python -m sealverify.witness {command}", description=__doc__.split("\n\n")[0])
    parser.add_argument("--repo", default=".", help="the witness repository (default: current directory)")
    parser.add_argument("--plan", help="the JSON file of commits: written by prepare, read by publish")
    if command == "prepare":
        parser.add_argument("--base", default=DEFAULT_BASE, help=f"public API base URL (default {DEFAULT_BASE})")
        parser.add_argument("--commit", action="store_true", help="also make the commits in the local repository (testing)")
        parser.add_argument("--no-stamp", action="store_true", help="do not stamp or upgrade line proofs on the calendars")
        args = parser.parse_args(argv)
        stamper = None if args.no_stamp else calendar_stamper
        upgrader = None if args.no_stamp else calendar_upgrader
        return run(Feed(args.base), args.repo, commit=args.commit, stamper=stamper, upgrader=upgrader, plan_path=args.plan)
    parser.add_argument("--github-repo", required=True, help="owner/name of the witness repository on GitHub")
    parser.add_argument("--branch", default="main")
    args = parser.parse_args(argv)
    if not args.plan:
        parser.error("publish needs --plan")
    return publish(args.repo, args.plan, args.github_repo, args.branch)


if __name__ == "__main__":
    sys.exit(main())
