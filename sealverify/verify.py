"""Check one seal record from the public feed.

The checks are a list per seal-format version, so v2 chain checks (`prev`,
the genesis Merkle root over the v1 hashes, the daily root) slot in as more
entries in `CHECKS[2]` without touching the v1 path.
"""

import hashlib
import re

from .jcs import CanonicalizationError, canonicalize, load_json

PASS = "PASS"
FAIL = "FAIL"
PENDING = "PENDING"
UNAVAILABLE = "UNAVAILABLE"
SKIPPED = "SKIPPED"

HASH_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
# v1 public preimage fields the feed also shows outside the hash.
SHOWN_FIELDS = ("visibility", "label", "probability", "window_end")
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
        self.forecast = None
        self.settlement = None
        self.label = None
        self.sealed_at_claim = None

    def add(self, name, status, detail):
        self.checks.append(Check(name, status, detail))

    @property
    def verdict(self):
        statuses = {check.status for check in self.checks}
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
            "label": self.label,
            "sealed_at_claimed": self.sealed_at_claim,
            "sealed_before": None
            if block is None
            else {"bitcoin_block": block.height, "block_hash": block.hash, "block_time": block.time_utc.isoformat()},
            "forecast": self.forecast,
            "settlement": self.settlement,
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
    digest = seal_digest(record)
    if digest is None:
        return
    preimage = record.get("preimage")
    if preimage is None:
        report.add(
            "preimage",
            UNAVAILABLE,
            "preimage not published by the feed yet; the hash cannot be recomputed from the feed alone",
        )
        return
    if not isinstance(preimage, str):
        report.add("preimage", FAIL, f"preimage is a {type(preimage).__name__}, not a string of the hashed bytes")
        return
    recomputed = hashlib.sha256(preimage.encode("utf-8")).digest()
    if recomputed != digest:
        report.add("preimage hash", FAIL, f"SHA-256(preimage) is {recomputed.hex()}, the feed's hash is {digest.hex()}")
        return
    report.add("preimage hash", PASS, "SHA-256(preimage) equals the published hash")
    try:
        value = load_json(preimage)
        canonical = canonicalize(value)
    except (CanonicalizationError, ValueError) as error:
        report.add("preimage form", FAIL, f"preimage is not valid JSON for RFC 8785: {error}")
        return
    if canonical != preimage:
        report.add("preimage form", FAIL, "preimage is not in RFC 8785 canonical form")
        return
    report.add("preimage form", PASS, "preimage is RFC 8785 canonical JSON")
    if not isinstance(value, dict):
        report.add("sealed fields", FAIL, "preimage is not a JSON object")
        return
    report.forecast = value
    differs = [
        field
        for field in SHOWN_FIELDS
        if field in value and field in record and record[field] is not None and record[field] != value[field]
    ]
    if differs:
        report.add(
            "sealed fields",
            FAIL,
            "the feed shows values that differ from what was sealed: "
            + ", ".join(f"{f} (feed {record[f]!r}, sealed {value[f]!r})" for f in differs),
        )
    else:
        shown = [f for f in SHOWN_FIELDS if f in value]
        report.add("sealed fields", PASS, "feed matches the sealed " + ", ".join(shown))


def check_proofs(record, report, ctx):
    from . import proofs

    digest = seal_digest(record)
    if digest is None:
        return
    urls = record.get("proof_urls") or []
    if not urls:
        report.add("proofs", FAIL, "the feed lists no proof_urls")
        return
    for url in urls:
        name = "proof " + url.rsplit("/", 1)[-1]
        status, detail, block = proofs.check_proof(url, digest, ctx)
        report.add(name, status, detail)
        if block is not None and (report.sealed_before is None or block.height < report.sealed_before.height):
            report.sealed_before = block


def check_v2_chain(record, report, ctx):
    report.add(
        "v2 chain",
        SKIPPED,
        "v2 chain checks (prev link, genesis Merkle root over the v1 hashes, daily root) are not implemented yet",
    )


def collect_settlement(record, report, ctx):
    status = record.get("settlement_status") or record.get("status")
    if status in ("settled", "void"):
        report.settlement = {field: record.get(field) for field in SETTLEMENT_FIELDS if field in record}


# Checks per seal-format version. A record with no `v` is v1.
CHECKS = {
    1: (check_identity, check_preimage, check_proofs, collect_settlement),
    2: (check_identity, check_preimage, check_proofs, check_v2_chain, collect_settlement),
}


def verify_record(record, ctx):
    report = Report(record.get("id") or "?")
    report.label = record.get("label")
    report.sealed_at_claim = record.get("sealed_at")
    version = record.get("v", 1)
    checks = CHECKS.get(version)
    if checks is None:
        report.add("format", FAIL, f"unknown seal format v={version!r}")
        return report
    for check in checks:
        check(record, report, ctx)
    return report
