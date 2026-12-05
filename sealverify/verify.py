"""Check one seal record from the public feed.

The format version comes from the sealed preimage (`v` inside the hashed
bytes), never from the feed. Every decision-relevant field the feed shows must
equal the sealed value; a field the feed shows that the preimage does not hold
is reported as an unsealed claim and never counted as verified.
"""

import datetime
import hashlib
import re
import urllib.parse

from .jcs import CanonicalizationError, canonicalize, load_json

PASS = "PASS"
FAIL = "FAIL"
PENDING = "PENDING"
UNAVAILABLE = "UNAVAILABLE"
SKIPPED = "SKIPPED"
# A field the feed shows that is not in the hashed preimage. Reported, never verified;
# it does not change the verdict, which is about what was sealed.
UNSEALED = "UNSEALED"

UTC = datetime.timezone.utc
HASH_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
# Decision-relevant fields the feed may show, in display order.
DECISION_FIELDS = ("visibility", "label", "question", "probability", "probability_bp", "window_end", "resolves_by",
                   "criteria", "void_rule", "baseline")
# Without these sealed, the forecast itself is not sealed: shown but unsealed means INCOMPLETE.
CORE_FIELDS = ("question", "probability", "probability_bp", "window_end", "resolves_by")
SETTLEMENT_FIELDS = (
    "settlement_status",
    "resolution",
    "hit",
    "settled",
    "outcome",
    "source_url",
    "settlement_sources",
    "settled_via",
)
# v1: a feed sealed_at later than the Bitcoin block (beyond block-time slack) or this long before it is refused.
V1_SEALED_AT_WINDOW = datetime.timedelta(hours=72)
BLOCK_SLACK = datetime.timedelta(hours=2)
V2_STAMP_LAG = datetime.timedelta(days=3)


class Check:
    def __init__(self, name, status, detail):
        self.name = name
        self.status = status
        self.detail = detail

    def as_dict(self):
        return {"check": self.name, "status": self.status, "detail": self.detail}


class Report:
    def __init__(self, seal_id):
        self.seal_id = seal_id
        self.checks = []
        self.sealed_before = None  # (BlockHeader) earliest verified Bitcoin block
        self.forecast = None  # the parsed preimage
        self.version = None  # from the preimage; None when there is no preimage
        self.settlement = None
        self.label = None
        self.sealed_at_claim = None
        self.unsealed = {}  # feed field -> value shown but not sealed

    def add(self, name, status, detail):
        self.checks.append(Check(name, status, detail))

    @property
    def verdict(self):
        statuses = {check.status for check in self.checks} - {UNSEALED}
        if FAIL in statuses:
            return "FAILED"
        if statuses <= {PASS}:
            return "VERIFIED"
        return "INCOMPLETE"

    def as_dict(self):
        block = self.sealed_before
        return {
            "id": self.seal_id,
            "verdict": self.verdict,
            "version": self.version,
            "label": self.label,
            "sealed_at_claimed": self.sealed_at_claim,
            "sealed_before": None
            if block is None
            else {"bitcoin_block": block.height, "block_hash": block.hash, "block_time": block.time_utc.isoformat()},
            "forecast": self.forecast,
            "unsealed_claims": self.unsealed,
            "settlement": self.settlement,
            "settlement_sealed": False,
            "checks": [check.as_dict() for check in self.checks],
        }


def seal_digest(record):
    """The 32-byte digest from `hash`, or None when it is not `sha256:<64 hex>`."""
    match = HASH_RE.match(record.get("hash") or "")
    return bytes.fromhex(match.group(1)) if match else None


def check_identity(record, report, ctx):
    digest = seal_digest(record)
    if digest is None:
        report.add("hash format", FAIL, f"hash is not sha256:<64 lowercase hex>: {record.get('hash')!r}")
        return
    expected = "seal_" + digest.hex()[:12]
    if record.get("id") != expected:
        report.add("id", FAIL, f"id {record.get('id')!r} is not {expected} (seal_ + first 12 hex of the hash)")
    else:
        report.add("id", PASS, f"{expected} is seal_ + the first 12 hex digits of the hash")


def check_preimage(record, report, ctx):
    """Check the preimage against the hash; return it parsed, or None."""
    digest = seal_digest(record)
    if digest is None:
        return None
    preimage = record.get("preimage")
    if preimage is None:
        report.add(
            "preimage",
            UNAVAILABLE,
            "preimage not published by the feed yet; the hash cannot be recomputed from the feed alone",
        )
        return None
    if not isinstance(preimage, str):
        report.add("preimage", FAIL, f"preimage is a {type(preimage).__name__}, not a string of the hashed bytes")
        return None
    recomputed = hashlib.sha256(preimage.encode("utf-8")).digest()
    if recomputed != digest:
        report.add("preimage hash", FAIL, f"SHA-256(preimage) is {recomputed.hex()}, the feed's hash is {digest.hex()}")
        return None
    report.add("preimage hash", PASS, "SHA-256(preimage) equals the published hash")
    try:
        value = load_json(preimage)
        canonical = canonicalize(value)
    except (CanonicalizationError, ValueError) as error:
        report.add("preimage form", FAIL, f"preimage is not valid JSON for RFC 8785: {error}")
        return None
    if canonical != preimage:
        report.add("preimage form", FAIL, "preimage is not in RFC 8785 canonical form")
        return None
    report.add("preimage form", PASS, "preimage is RFC 8785 canonical JSON")
    if not isinstance(value, dict):
        report.add("sealed fields", FAIL, "preimage is not a JSON object")
        return None
    report.forecast = value
    return value


def preimage_version(preimage, report):
    """1 or 2, from the sealed bytes. The feed's own `v` is ignored."""
    if preimage is None:
        return None
    if "v" not in preimage:
        return 1
    if type(preimage["v"]) is int and preimage["v"] == 2:
        return 2
    report.add("format", FAIL, f"unknown seal format v={preimage['v']!r} in the preimage")
    return None


def check_v2_schema(preimage, report, ctx):
    from . import sealv2

    try:
        sealv2.validate(preimage)
    except sealv2.SchemaError as error:
        report.add("v2 schema", FAIL, f"the sealed record is not a valid v2 seal: {error}")
        return False
    if preimage.get("kind") != "seal":
        report.add("v2 schema", FAIL, f"the sealed record is a {preimage.get('kind')!r}, not a seal")
        return False
    report.add("v2 schema", PASS, "the sealed record is a well-formed v2 seal")
    return True


def _sealed_value(field, preimage, version):
    """(present, value) of the sealed counterpart of a feed field."""
    if field == "question":
        forecast = preimage.get("forecast")
        if isinstance(forecast, str) and forecast.startswith("Yes: "):
            return True, forecast[len("Yes: "):]
        return False, None
    if field == "probability":
        if version == 2:
            bp = preimage.get("probability_bp")
            return (True, bp / 10000) if type(bp) is int else (False, None)
        return ("probability" in preimage), preimage.get("probability")
    if field == "resolves_by":
        return ("window_end" in preimage), preimage.get("window_end")
    if field == "criteria":
        return ("criteria" in preimage), preimage.get("criteria")
    return (field in preimage), preimage.get(field)


def _same(field, shown, sealed):
    if field == "criteria" and isinstance(shown, str) and isinstance(sealed, dict):
        return shown == sealed.get("text")
    if field == "question" and isinstance(shown, str):
        return shown in (sealed, "Yes: " + sealed)
    if isinstance(shown, bool) or isinstance(sealed, bool):
        return shown is sealed
    return shown == sealed


def check_fields(record, preimage, version, report):
    """Every decision-relevant field the feed shows equals the sealed value, or is reported as unsealed."""
    shown = {f: record[f] for f in DECISION_FIELDS if record.get(f) is not None}
    if preimage is None:
        report.unsealed.update(shown)
        if shown:
            report.add("unsealed claims", UNSEALED, "no verified preimage: every field the feed shows is unsealed: " + ", ".join(shown))
        return
    matched, differs, unsealed = [], [], []
    for field, value in shown.items():
        present, sealed = _sealed_value(field, preimage, version)
        if not present:
            unsealed.append(field)
        elif _same(field, value, sealed):
            matched.append(field)
        else:
            differs.append(f"{field} (feed {value!r}, sealed {sealed!r})")
    if differs:
        report.add("sealed fields", FAIL, "the feed shows values that differ from what was sealed: " + "; ".join(differs))
    elif matched:
        report.add("sealed fields", PASS, "feed matches the sealed " + ", ".join(matched))
    for field in unsealed:
        report.unsealed[field] = shown[field]
    core = [f for f in unsealed if f in CORE_FIELDS]
    other = [f for f in unsealed if f not in CORE_FIELDS]
    if core:
        report.add(
            "unsealed forecast",
            UNAVAILABLE,
            "the feed shows " + ", ".join(f"{f} {shown[f]!r}" for f in core) + " but the preimage does not hold it: unsealed claim",
        )
    if other:
        report.add("unsealed claims", UNSEALED, "shown by the feed, not in the preimage: " + ", ".join(other))


def _proof_url_allowed(url, feed):
    """A proof URL is a path on the API, or an absolute URL on the API's own origin."""
    if not isinstance(url, str) or not url:
        return False
    parsed = urllib.parse.urlsplit(url)
    if not parsed.scheme and not parsed.netloc:
        return url.startswith("/") and not url.startswith("//")
    base = getattr(feed, "base", None)
    if not base:
        return False
    origin = urllib.parse.urlsplit(base)
    return (parsed.scheme, parsed.netloc) == (origin.scheme, origin.netloc) and parsed.username is None


def check_proofs(record, report, ctx):
    from . import proofs
    from .feed import FeedError

    digest = seal_digest(record)
    if digest is None:
        return
    urls = record.get("proof_urls") or []
    if not urls:
        report.add("proofs", FAIL, "the feed lists no proof_urls")
        return
    if len(set(map(str, urls))) != len(urls):
        report.add("proofs", FAIL, "the same proof is listed twice; the two calendar proofs must differ")
        return
    seen = {}
    for url in urls:
        name = "proof " + str(url).rsplit("/", 1)[-1]
        if not _proof_url_allowed(url, ctx.feed):
            report.add(name, FAIL, f"refused: {url!r} is not on the API's own origin; not fetched")
            continue
        try:
            raw = ctx.feed.get_bytes(url)
        except FeedError as error:
            report.add(name, UNAVAILABLE, f"could not download: {error}")
            continue
        if raw in seen.values():
            report.add(name, FAIL, "this proof is byte-for-byte the same as another listed proof; the two must differ")
            continue
        seen[url] = raw
        status, detail, block = proofs.check_proof_bytes(raw, digest, ctx)
        report.add(name, status, detail)
        if block is not None and (report.sealed_before is None or block.height < report.sealed_before.height):
            report.sealed_before = block
    if len(urls) < 2:
        report.add("proofs", FAIL, "a seal needs two calendar proofs; the feed lists one")


def _utc(value):
    try:
        return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except (TypeError, ValueError):
        return None


def check_sealed_at(record, preimage, version, report, now=None):
    """sealed_at must agree with the Bitcoin block (SCHEMA: proof between sealed_at - 2h and D+3 00:00Z)."""
    block = report.sealed_before
    if version == 2:
        sealed = _utc(preimage.get("sealed_at"))
        name = "sealed_at"
        if sealed is None:
            return
        deadline = datetime.datetime.combine(sealed.date(), datetime.time(), UTC) + V2_STAMP_LAG
        if block is None:
            now = now or datetime.datetime.now(UTC)
            if now > deadline:
                report.add(name, FAIL, f"no Bitcoin proof by {deadline:%Y-%m-%dT%H:%MZ}, three days after the sealed day")
            return
        at = block.time_utc
        if at < sealed - BLOCK_SLACK or at > deadline + BLOCK_SLACK:
            report.add(name, FAIL, f"the sealed sealed_at {preimage['sealed_at']} does not fit Bitcoin block {block.height} "
                       f"({at:%Y-%m-%d %H:%M:%S} UTC): the proof must come after sealed_at and by 00:00 UTC three days later")
        else:
            report.add(name, PASS, f"sealed_at {preimage['sealed_at']} fits Bitcoin block {block.height}")
        return
    claim = record.get("sealed_at")
    if claim is None or block is None:
        return
    name = "sealed_at (unsealed claim)"
    sealed = _utc(claim)
    if sealed is None:
        report.add(name, FAIL, f"sealed_at {claim!r} is not a UTC timestamp")
        return
    at = block.time_utc
    if sealed > at + BLOCK_SLACK:
        report.add(name, FAIL, f"the feed says sealed_at {claim}, after Bitcoin block {block.height} ({at:%Y-%m-%d %H:%M:%S} UTC) already held the hash")
    elif at - sealed > V1_SEALED_AT_WINDOW:
        report.add(name, FAIL, f"the feed says sealed_at {claim}, more than 72 hours before the first Bitcoin block ({at:%Y-%m-%d %H:%M:%S} UTC): "
                   "the claimed time is not supported")
    else:
        report.add(name, PASS, f"the feed's sealed_at {claim} is within 72 hours before Bitcoin block {block.height}")


def check_v2_chain(record, preimage, report, ctx):
    """The seal is in the public log, and the log passes the reference chain checks."""
    from .feed import FeedError
    from .log import LogError, load_chain

    if not hasattr(ctx, "chain_result"):
        try:
            ctx.chain_result = ("ok", load_chain(ctx.feed))
        except FeedError as error:
            ctx.chain_result = ("unavailable", str(error))
        except (LogError, ValueError) as error:
            ctx.chain_result = ("failed", str(error))
    state, value = ctx.chain_result
    if state == "unavailable":
        report.add("v2 chain", UNAVAILABLE, f"could not read the log: {value}")
        return
    if state == "failed":
        report.add("v2 chain", FAIL, f"the public log does not verify: {value}")
        return
    if value is None:
        report.add("v2 chain", UNAVAILABLE, "the public log (/public/v1/log) is not served yet")
        return
    h = seal_digest(record).hex()
    if h not in value.index:
        report.add("v2 chain", FAIL, "the seal is not in the public log")
        return
    position = value.index[h]
    if value.items[position].get("canonical") != record.get("preimage"):
        report.add("v2 chain", FAIL, f"log record {position} has this hash but other bytes than the preimage")
        return
    report.add("v2 chain", PASS, f"log record {position} of {len(value.hashes)}; the log verifies from the genesis")


def collect_settlement(record, report, ctx):
    status = record.get("settlement_status") or record.get("status")
    if status in ("settled", "void"):
        report.settlement = {field: record.get(field) for field in SETTLEMENT_FIELDS if field in record}


def verify_record(record, ctx, now=None):
    report = Report(record.get("id") or "?")
    report.label = record.get("label")
    report.sealed_at_claim = record.get("sealed_at")
    check_identity(record, report, ctx)
    preimage = check_preimage(record, report, ctx)
    version = preimage_version(preimage, report)
    report.version = version
    if version == 2:
        check_v2_schema(preimage, report, ctx)
    check_fields(record, preimage, version, report)
    check_proofs(record, report, ctx)
    check_sealed_at(record, preimage, version, report, now=now)
    if version == 2:
        check_v2_chain(record, preimage, report, ctx)
    collect_settlement(record, report, ctx)
    return report
