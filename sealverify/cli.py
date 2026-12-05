"""python -m sealverify [verify] (<seal_id> ... | --all)
   python -m sealverify roots [--repo DIR] [--offline]"""

import argparse
import json
import sys

from .bitcoin import ExplorerHeaders
from .feed import DEFAULT_BASE, Feed, FeedError, NotFound
from .proofs import Context
from .verify import verify_record

EXIT_VERIFIED = 0
EXIT_FAILED = 1
EXIT_ERROR = 2
EXIT_INCOMPLETE = 3

MARK = {"PASS": "ok  ", "FAIL": "FAIL", "PENDING": "wait", "UNAVAILABLE": "n/a ", "SKIPPED": "skip", "UNSEALED": "note"}


def parse_args(argv):
    if argv and argv[0] == "verify":
        argv = argv[1:]
    parser = argparse.ArgumentParser(
        prog="python -m sealverify",
        description="Check Timepoint sealed forecasts from the public feed: the hash, the OpenTimestamps proofs, the settlement.",
    )
    parser.add_argument("seal_ids", nargs="*", metavar="seal_id", help="e.g. seal_4d9bbdb9f959")
    parser.add_argument("--all", action="store_true", help="check every seal in the public list")
    parser.add_argument("--base", default=DEFAULT_BASE, help=f"public API base URL (default {DEFAULT_BASE})")
    parser.add_argument("--no-bitcoin", action="store_true", help="do not fetch Bitcoin block headers from public explorers")
    parser.add_argument("--upgrade", action="store_true", help="ask the OpenTimestamps calendars to complete pending proofs")
    parser.add_argument("--json", action="store_true", help="print one JSON report per seal")
    args = parser.parse_args(argv)
    if not args.all and not args.seal_ids:
        parser.error("give a seal id or --all")
    return args


def print_report(report, out):
    out.write(f"{report.seal_id}  {report.verdict}\n")
    if report.label:
        out.write(f"  label: {report.label}\n")
    if report.forecast:
        f = report.forecast
        if "probability_bp" in f:
            probability = f"{f['probability_bp']} bp"
        elif "probability" in f:
            probability = f["probability"]
        else:
            probability = "not sealed"
        out.write(
            f"  sealed forecast (v{report.version}): {f.get('forecast')}  probability {probability}"
            f"  window ends {f.get('window_end', 'not sealed')}\n"
        )
    for key, value in report.unsealed.items():
        out.write(f"  unsealed claim: {key} = {value!r} (shown by the feed, not in the hash)\n")
    for check in report.checks:
        out.write(f"  [{MARK.get(check.status, check.status)}] {check.name}: {check.detail}\n")
    block = report.sealed_before
    if block is not None:
        out.write(
            f"  => sealed before {block.time_utc:%Y-%m-%d %H:%M:%S} UTC (Bitcoin block {block.height});"
            + (
                f" sealed_at {report.forecast.get('sealed_at')} (sealed)\n"
                if report.version == 2
                else f" the feed claims sealed_at {report.sealed_at_claim} (unsealed claim)\n"
            )
        )
    if report.settlement:
        s = report.settlement
        out.write("  settlement (unsealed claim: from the feed, not hashed or timestamped by this seal):\n")
        for key, value in s.items():
            out.write(f"    {key} (unsealed claim): {value if not isinstance(value, list) else ', '.join(map(str, value))}\n")
    elif report.checks:
        out.write("  settlement: open (not settled yet)\n")
    out.write("\n")


def main(argv=None, out=sys.stdout, ctx=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "roots":
        from . import roots

        return roots.main(argv[1:], out=out, ctx=ctx)
    args = parse_args(argv)
    if ctx is None:
        ctx = Context(Feed(args.base), headers=None if args.no_bitcoin else ExplorerHeaders(), upgrade=args.upgrade)
    feed = ctx.feed

    records = []
    errors = 0
    if args.all:
        try:
            records = feed.seals()
        except FeedError as error:
            print(f"error: could not read the seal list: {error}", file=sys.stderr)
            return EXIT_ERROR
    for seal_id in args.seal_ids:
        try:
            records.append(feed.seal(seal_id))
        except NotFound:
            print(f"error: {seal_id}: no such seal in the public feed", file=sys.stderr)
            errors += 1
        except FeedError as error:
            print(f"error: {seal_id}: {error}", file=sys.stderr)
            errors += 1

    verdicts = []
    for record in records:
        report = verify_record(record, ctx)
        verdicts.append(report.verdict)
        if args.json:
            out.write(json.dumps(report.as_dict(), ensure_ascii=False) + "\n")
        else:
            print_report(report, out)

    if len(records) > 1 and not args.json:
        counts = {v: verdicts.count(v) for v in ("VERIFIED", "INCOMPLETE", "FAILED")}
        out.write(
            f"{len(records)} seals: {counts['VERIFIED']} verified, {counts['INCOMPLETE']} incomplete, {counts['FAILED']} failed\n"
        )
    if "FAILED" in verdicts:
        return EXIT_FAILED
    if errors:
        return EXIT_ERROR
    if "INCOMPLETE" in verdicts:
        return EXIT_INCOMPLETE
    return EXIT_VERIFIED
