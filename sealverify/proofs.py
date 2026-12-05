"""Check one detached OpenTimestamps proof against a seal digest."""

from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation

from .bitcoin import BlockError
from .feed import FeedError
from .otsproof import fetch_calendar, load_timestamp, upgrade_timestamp
from .verify import FAIL, PASS, PENDING, UNAVAILABLE


class Context:
    """What a check may reach: the feed, a Bitcoin header source (None to skip), calendar upgrades."""

    def __init__(self, feed, headers=None, upgrade=False, calendar_fetch=fetch_calendar):
        self.feed = feed
        self.headers = headers
        self.upgrade = upgrade
        self.calendar_fetch = calendar_fetch


def check_proof(url, digest, ctx):
    """(status, detail, verified BlockHeader or None) for the proof at `url`."""
    try:
        raw = ctx.feed.get_bytes(url)
    except FeedError as error:
        return UNAVAILABLE, f"could not download: {error}", None
    return check_proof_bytes(raw, digest, ctx)


def check_proof_bytes(raw, digest, ctx):
    """(status, detail, verified BlockHeader or None) for proof bytes already in hand."""
    try:
        timestamp = load_timestamp(raw, digest)
    except ValueError as error:
        return FAIL, str(error), None

    upgraded = False
    if ctx.upgrade and not _bitcoin(timestamp):
        try:
            upgraded = upgrade_timestamp(timestamp, ctx.calendar_fetch)
        except Exception as error:  # a calendar hiccup must not hide what the proof already shows
            upgraded = False
            note = f" (calendar upgrade failed: {error})"
        else:
            note = " (upgraded from the calendar just now)" if upgraded else ""
    else:
        note = ""

    attestations = _bitcoin(timestamp)
    if attestations:
        if ctx.headers is None:
            heights = ", ".join(str(a.height) for _msg, a in attestations)
            return UNAVAILABLE, f"complete: reaches Bitcoin block {heights}; block header not checked (--no-bitcoin){note}", None
        best = None
        problems = []
        for msg, attestation in attestations:
            try:
                header, sources = ctx.headers.header(attestation.height)
            except BlockError as error:
                problems.append(str(error))
                continue
            try:
                header.check_work()
            except BlockError as error:
                return FAIL, f"header from {', '.join(sources)} has no valid proof of work: {error}", None
            if header.merkle_root != msg:
                return (
                    FAIL,
                    f"proof says block {attestation.height} but its Merkle root {header.merkle_root[::-1].hex()} "
                    f"is not the proof's result {msg[::-1].hex()}",
                    None,
                )
            if best is None or header.height < best.height:
                best = header
                best_sources = sources
        if best is None:
            return UNAVAILABLE, "complete, but no block header could be read: " + "; ".join(problems), None
        return (
            PASS,
            f"sealed before {best.time_utc:%Y-%m-%d %H:%M:%S} UTC: Bitcoin block {best.height} "
            f"({best.hash}; header from {', '.join(best_sources)}){note}",
            best,
        )

    pending = sorted({a.uri for _msg, a in timestamp.all_attestations() if isinstance(a, PendingAttestation)})
    if pending:
        return PENDING, "pending: not yet in a Bitcoin block; calendar " + ", ".join(pending) + note, None
    return FAIL, "proof has no Bitcoin or pending attestation", None


def _bitcoin(timestamp):
    return [
        (msg, attestation)
        for msg, attestation in timestamp.all_attestations()
        if isinstance(attestation, BitcoinBlockHeaderAttestation)
    ]
