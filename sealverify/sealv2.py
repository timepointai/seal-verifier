# Ported unchanged from Timepoint's seal tooling (scripts/seal/sealv2.py on timepoint-beta master), except the jcs import.
"""Seal format v2: the reference implementation of scripts/seal/SCHEMA.md.

Every v2 record is one JSON object with a closed key set. Its hash is the
SHA-256 of its RFC 8785 canonical JSON (jcs.py), as for v1. This module checks
a record against the schema, hashes it, builds the Merkle roots (genesis and
daily root), walks a chain and checks the daily roots over it. It reads no
network and no database: OpenTimestamps times are passed in by the caller.
"""

import datetime
import hashlib
import re
import unicodedata
import urllib.parse

from .jcs import canonical_bytes, load_json


V = 2
KINDS = ("genesis", "seal", "settlement", "dispute", "daily_root")
# Kinds that are appended to the public log and carry `prev`.
CHAINED = ("genesis", "seal", "settlement", "dispute")

KEYS = {
    "genesis": {"v", "kind", "prev", "as_of", "v1_count", "v1_root", "v1_settled", "withdrawn"},
    "seal": {
        "v", "kind", "visibility", "label", "forecast", "probability_bp", "window_end", "sealed_at",
        "prev", "criteria", "void_rule", "baseline", "supersedes",
    },
    "settlement": {
        "v", "kind", "prev", "seal", "resolution", "settled", "outcome", "source_url",
        "evidence", "settled_via", "settled_by", "supersedes",
    },
    "dispute": {"v", "kind", "prev", "target", "status", "opens", "claim", "source_url", "raised_by", "remedy"},
    "daily_root": {"v", "kind", "day", "prev_root", "first", "head", "count", "root"},
}
MODEL_KEYS = {"id", "prompt_id", "prompt_sha256", "raw_response_sha256", "temperature_milli", "n_samples", "probability_bp"}
RESOLUTIONS = {"yes": "Yes:", "no": "No:", "void": "Void:"}
# Who settles: the hourly sweep, or the operator. No other value.
SETTLERS = {"auto": "auto_settle", "person": "timepoint-operator"}

# No date in a record is earlier than the first v1 seal.
FLOOR = "2026-10-16"
# A re-seal is made within this long of the seal it replaces.
RESEAL_WINDOW = datetime.timedelta(hours=24)
# A root of day D is in a public git commit by D+1 01:00Z (the fast witness).
COMMIT_LAG = datetime.timedelta(days=1, hours=1)
# A root of day D, and a seal sealed on day D, is attested on Bitcoin by
# D+3 00:00Z. OpenTimestamps calendars usually take hours, not always.
STAMP_LAG = datetime.timedelta(days=3)
# A Bitcoin block's time may run this far behind the real time.
STAMP_EARLY = datetime.timedelta(hours=2)

HEX64 = re.compile(r"^[0-9a-f]{64}$")
HANDLE = re.compile(r"^[a-z0-9][a-z0-9_.:/-]{0,79}$")
TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
# Shapes that never belong in a public preimage, wherever they appear: a UUID
# with or without its dashes (a run of exactly 32 hex digits; a 64-digit hash
# is not one), and an email address.
UUID = re.compile(
    r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
    r"(?![0-9a-fA-F])"
)
EMAIL = re.compile(r"[^\s@/:]+@[^\s@/]+\.[^\s@/]+")
# Unicode categories refused in text: controls, format characters (zero-width
# and bidi controls), line and paragraph separators (U+2028, U+2029).
REFUSED_CATEGORIES = ("Cc", "Cf", "Zl", "Zp")

# Letters of other scripts that read as a Latin letter, for the name check
# only. Applied before case folding. test-fixtures/v2/names.json carries the
# same table for ports.
_CONFUSABLES = (
    # Cyrillic capitals, then small letters
    "0410A 0412B 0421C 0415E 041DH 0406I 0408J 041AK 041CM 041EO 0420P 0405S 0422T 0425X 0423Y 0500D 051AQ 051CW "
    "0430a 0441c 0435e 04BBh 0456i 0458j 043Eo 0440p 0455s 0445x 0443y 0501d 051Bq 051Dw 04CFl "
    # Greek capitals, then small letters
    "0391A 0392B 0395E 0396Z 0397H 0399I 039AK 039CM 039DN 039FO 03A1P 03A4T 03A5Y 03A7X 03BFo 03BDv 03B9i"
)
CONFUSABLES = {chr(int(pair[:4], 16)): pair[4] for pair in _CONFUSABLES.split()}


class SchemaError(ValueError):
    pass


def _fail(message):
    raise SchemaError(message)


def _keys(value, expected, what):
    if not isinstance(value, dict):
        _fail(f"{what} must be an object")
    if set(value) != set(expected):
        extra = sorted(set(value) - set(expected))
        missing = sorted(set(expected) - set(value))
        _fail(f"{what} keys: unknown {extra}, missing {missing}")


def _hash(value, what, nullable=False):
    if value is None and nullable:
        return
    if not isinstance(value, str) or not HEX64.match(value):
        _fail(f"{what} must be 64 lowercase hex digits")


def _text(value, what, limit):
    # len() counts Unicode code points, which is the unit of every limit.
    if not isinstance(value, str) or not value or len(value) > limit:
        _fail(f"{what} must be 1 to {limit} code points")
    if value != value.strip() or any(unicodedata.category(c) in REFUSED_CATEGORIES for c in value):
        _fail(f"{what} must be one trimmed line with no control, format or separator characters")
    if unicodedata.normalize("NFC", value) != value:
        _fail(f"{what} must be NFC")


def _date(value, what):
    try:
        ok = isinstance(value, str) and datetime.date.fromisoformat(value).isoformat() == value
    except ValueError:
        ok = False
    if not ok:
        _fail(f"{what} must be a date, YYYY-MM-DD")
    if value < FLOOR:
        _fail(f"{what} is before {FLOOR}, the first seal")


def _time(value):
    return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")


def _timestamp(value, what):
    try:
        ok = isinstance(value, str) and bool(TIMESTAMP.match(value)) and bool(_time(value))
    except ValueError:
        ok = False
    if not ok:
        _fail(f"{what} must be UTC to the second, YYYY-MM-DDTHH:MM:SSZ")
    if value[:10] < FLOOR:
        _fail(f"{what} is before {FLOOR}, the first seal")


def _https(value, what, nullable=False):
    if value is None and nullable:
        return
    ok = isinstance(value, str) and 0 < len(value) <= 500 and all("!" <= c <= "~" for c in value)
    if ok:
        parsed = urllib.parse.urlparse(value)
        ok = parsed.scheme == "https" and bool(parsed.hostname) and parsed.username is None and parsed.password is None
    if not ok:
        _fail(f"{what} must be an ASCII https URL without credentials")


def _int(value, what, low, high):
    # type() and not isinstance(): true/false are not numbers, and 2.0 is not
    # the integer 2 although both canonicalize to "2".
    if type(value) is not int or not low <= value <= high:
        _fail(f"{what} must be an integer from {low} to {high}, written without a fraction or exponent")


def _handle(value, what):
    if not isinstance(value, str) or not HANDLE.match(value):
        _fail(f"{what} must be a short lowercase ASCII id")


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)


def skeleton(text):
    """The form two names are compared in: look-alike letters, width, case and accents folded away."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(CONFUSABLES.get(c, c) for c in text)
    text = "".join(c for c in unicodedata.normalize("NFKD", text) if unicodedata.category(c) != "Mn")
    text = unicodedata.normalize("NFKC", text.casefold())
    return " ".join("".join(c if c.isalnum() else " " for c in text).split())


def names_blocked(text, blocked):
    """Whether `text` names any of `blocked`: as whole words, or run together."""
    words = f" {skeleton(text)} "
    squashed = words.replace(" ", "")
    for name in blocked:
        name = skeleton(name)
        # A name of fewer than 4 letters would match common words.
        if len(name.replace(" ", "")) < 4:
            continue
        if f" {name} " in words or (" " in name and name.replace(" ", "") in squashed):
            return True
    return False


def _private_shapes(record, blocked):
    """No string anywhere in a preimage holds a UUID, an email address or a blocked name."""
    for value in _strings(record):
        folded = unicodedata.normalize("NFKC", value)
        if UUID.search(folded):
            _fail("a preimage must not contain a UUID, with or without dashes (run, client and workspace ids are private)")
        if EMAIL.search(folded):
            _fail("a preimage must not contain an email address")
        if names_blocked(value, blocked):
            _fail("a preimage names a blocked organisation or person")


def _genesis(r):
    if r["prev"] is not None:
        _fail("genesis.prev must be null")
    _timestamp(r["as_of"], "genesis.as_of")
    _int(r["v1_count"], "genesis.v1_count", 1, 10**9)
    _hash(r["v1_root"], "genesis.v1_root")
    if not isinstance(r["v1_settled"], list) or not isinstance(r["withdrawn"], list):
        _fail("genesis.v1_settled and genesis.withdrawn must be lists")
    for h in r["v1_settled"]:
        _hash(h, "genesis.v1_settled entry")
    if r["v1_settled"] != sorted(set(r["v1_settled"])):
        _fail("genesis.v1_settled must be sorted, without repeats")
    for row in r["withdrawn"]:
        _keys(row, {"hash", "replaced_by"}, "genesis.withdrawn entry")
        _hash(row["hash"], "withdrawn.hash")
        _hash(row["replaced_by"], "withdrawn.replaced_by")
    hashes = [row["hash"] for row in r["withdrawn"]]
    if hashes != sorted(set(hashes)):
        _fail("genesis.withdrawn must be sorted by hash, without repeats")


def _seal(r):
    if r["visibility"] != "public":
        _fail("only a public seal enters the public log")
    _text(r["label"], "label", 400)
    _text(r["forecast"], "forecast", 400)
    if not r["forecast"].startswith("Yes: "):
        _fail('forecast must be "Yes: " and the question')
    _int(r["probability_bp"], "probability_bp", 0, 10000)
    _date(r["window_end"], "window_end")
    _timestamp(r["sealed_at"], "sealed_at")
    if r["sealed_at"][:10] >= r["window_end"]:
        _fail("a seal is made before the day its window ends")
    _hash(r["prev"], "prev")
    _keys(r["criteria"], {"text", "source", "source_url"}, "criteria")
    _text(r["criteria"]["text"], "criteria.text", 600)
    _text(r["criteria"]["source"], "criteria.source", 80)
    _https(r["criteria"]["source_url"], "criteria.source_url", nullable=True)
    _text(r["void_rule"], "void_rule", 400)
    baseline = r["baseline"]
    _keys(baseline, {"model", "model_absent", "market"}, "baseline")
    if (baseline["model"] is None) == (baseline["model_absent"] is None):
        _fail("baseline needs the cold-model answer, or model_absent saying why there is none (one of the two)")
    if baseline["model"] is None:
        _text(baseline["model_absent"], "baseline.model_absent", 240)
    else:
        model = baseline["model"]
        _keys(model, MODEL_KEYS, "baseline.model")
        _handle(model["id"], "baseline.model.id")
        _handle(model["prompt_id"], "baseline.model.prompt_id")
        _hash(model["prompt_sha256"], "baseline.model.prompt_sha256")
        _hash(model["raw_response_sha256"], "baseline.model.raw_response_sha256")
        _int(model["temperature_milli"], "baseline.model.temperature_milli", 0, 2000)
        _int(model["n_samples"], "baseline.model.n_samples", 1, 1000)
        _int(model["probability_bp"], "baseline.model.probability_bp", 0, 10000)
    if baseline["market"] is not None:
        market = baseline["market"]
        _keys(market, {"value_bp", "source", "as_of"}, "baseline.market")
        _int(market["value_bp"], "baseline.market.value_bp", 0, 10000)
        _https(market["source"], "baseline.market.source")
        _timestamp(market["as_of"], "baseline.market.as_of")
        if market["as_of"] > r["sealed_at"]:
            _fail("baseline.market.as_of is after sealed_at")
    if r["supersedes"] is not None:
        _keys(r["supersedes"], {"seal", "reason", "dispute"}, "supersedes")
        _hash(r["supersedes"]["seal"], "supersedes.seal")
        _text(r["supersedes"]["reason"], "supersedes.reason", 240)
        _hash(r["supersedes"]["dispute"], "supersedes.dispute", nullable=True)


def _settlement(r):
    _hash(r["prev"], "prev")
    _hash(r["seal"], "settlement.seal")
    if r["resolution"] not in RESOLUTIONS:
        _fail("resolution must be yes, no or void")
    _date(r["settled"], "settled")
    _text(r["outcome"], "outcome", 240)
    if not r["outcome"].startswith(RESOLUTIONS[r["resolution"]]):
        _fail(f"outcome must start with {RESOLUTIONS[r['resolution']]}")
    _https(r["source_url"], "source_url")
    if r["settled_via"] not in SETTLERS:
        _fail("settled_via must be person or auto")
    if r["settled_by"] != SETTLERS[r["settled_via"]]:
        _fail("settled_by is auto_settle for an automatic settlement and timepoint-operator for a person's")
    auto = r["settled_via"] == "auto"
    evidence = r["evidence"]
    if not isinstance(evidence, list) or not evidence or (auto and len(evidence) != 2):
        _fail("evidence must hold at least one quoted read (exactly two for an automatic settlement)")
    for read in evidence:
        _keys(read, {"url", "quote", "date", "read_by"}, "evidence entry")
        _https(read["url"], "evidence.url")
        _text(read["quote"], "evidence.quote", 300)
        _date(read["date"], "evidence.date")
        _handle(read["read_by"], "evidence.read_by")
        if auto == (read["read_by"] == "person"):
            _fail("evidence.read_by is a model id for an automatic settlement and person for a person's")
    if auto and len({read["read_by"] for read in evidence}) != 2:
        _fail("an automatic settlement needs two different models")
    if r["supersedes"] is not None:
        _keys(r["supersedes"], {"settlement", "dispute"}, "settlement.supersedes")
        _hash(r["supersedes"]["settlement"], "supersedes.settlement", nullable=True)
        _hash(r["supersedes"]["dispute"], "supersedes.dispute")


def _dispute(r):
    _hash(r["prev"], "prev")
    _hash(r["target"], "dispute.target")
    if r["status"] not in ("opened", "upheld", "rejected"):
        _fail("dispute.status must be opened, upheld or rejected")
    _hash(r["opens"], "dispute.opens", nullable=True)
    if (r["status"] == "opened") != (r["opens"] is None):
        _fail("an opened entry has opens null; an upheld or rejected entry names the entry that opened it")
    _text(r["claim"], "dispute.claim", 240)
    _https(r["source_url"], "dispute.source_url", nullable=True)
    if r["raised_by"] not in ("public", "timepoint"):
        _fail("dispute.raised_by must be public or timepoint")
    _hash(r["remedy"], "dispute.remedy", nullable=True)
    if (r["status"] == "upheld") != (r["remedy"] is not None):
        _fail("an upheld entry names its remedy; any other entry has remedy null")


def _daily_root(r):
    _date(r["day"], "day")
    _hash(r["prev_root"], "prev_root", nullable=True)
    _hash(r["first"], "first")
    _hash(r["head"], "head")
    _int(r["count"], "count", 1, 10**9)
    _hash(r["root"], "root")
    if r["count"] == 1 and r["first"] != r["head"]:
        _fail("a root over one record has first equal to head")


_CHECKS = {
    "genesis": _genesis,
    "seal": _seal,
    "settlement": _settlement,
    "dispute": _dispute,
    "daily_root": _daily_root,
}


def validate(record, blocked=()):
    """Raise SchemaError unless `record` is a well-formed v2 record.

    `blocked` is the caller's list of names that must never be published (the
    server passes its denylist and every client and workspace name).
    """
    if not isinstance(record, dict):
        _fail("a record must be a JSON object")
    kind = record.get("kind")
    if kind not in KINDS:
        _fail(f"kind must be one of {', '.join(KINDS)}")
    _keys(record, KEYS[kind], kind)
    if type(record["v"]) is not int or record["v"] != V:
        _fail("v must be the integer 2, written 2")
    _CHECKS[kind](record)
    _private_shapes(record, blocked)


def load_record(text, blocked=()):
    """Parse one record from JSON text and check it, number tokens included.

    A number written with a fraction or an exponent (2.0, 2e0) parses as a
    float and is refused, as is a duplicate key.
    """
    record = load_json(text)
    validate(record, blocked)
    return record


def record_hash(record, blocked=()):
    """The record's hash: SHA-256 of its canonical JSON, as lowercase hex."""
    validate(record, blocked)
    return hashlib.sha256(canonical_bytes(record)).hexdigest()


def raw_response_hash(responses):
    """baseline.model.raw_response_sha256: the model's raw replies, in the order received."""
    if not responses or not all(isinstance(r, str) for r in responses):
        _fail("raw responses must be a non-empty list of strings")
    return hashlib.sha256(canonical_bytes(list(responses))).hexdigest()


# ---------------------------------------------------------------------------
# Merkle tree (RFC 6962, section 2.1) over 32-byte record hashes
# ---------------------------------------------------------------------------


def _leaf(hash_hex):
    if not isinstance(hash_hex, str) or not HEX64.match(hash_hex):
        _fail("a Merkle leaf must be 64 lowercase hex digits")
    return hashlib.sha256(b"\x00" + bytes.fromhex(hash_hex)).digest()


def _split(count):
    k = 1
    while k * 2 < count:
        k *= 2
    return k


def _tree(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return hashlib.sha256(b"\x01" + _tree(leaves[:k]) + _tree(leaves[k:])).digest()


def merkle_root(hashes):
    """Root over record hashes in the order given. An empty list has no root."""
    if not hashes:
        _fail("a Merkle root needs at least one leaf")
    return _tree([_leaf(h) for h in hashes]).hex()


def merkle_proof(hashes, index):
    """The audit path for hashes[index]: sibling hashes from the leaf up."""
    if not 0 <= index < len(hashes):
        _fail("no such leaf")

    def path(leaves, i):
        if len(leaves) == 1:
            return []
        k = _split(len(leaves))
        if i < k:
            return path(leaves[:k], i) + [_tree(leaves[k:]).hex()]
        return path(leaves[k:], i - k) + [_tree(leaves[:k]).hex()]

    return path([_leaf(h) for h in hashes], index)


def verify_proof(hash_hex, index, count, proof, root):
    """True when `proof` shows `hash_hex` is leaf `index` of a `count`-leaf tree with this root.

    The leaf, the root and every sibling must be exactly 32 bytes (64 lowercase hex digits).
    """

    def up(i, n, rest):
        if n == 1:
            return _leaf(hash_hex), rest
        k = _split(n)
        node, rest = up(i, k, rest) if i < k else up(i - k, n - k, rest)
        if not rest:
            _fail("proof is too short")
        sibling = bytes.fromhex(rest[0])
        pair = node + sibling if i < k else sibling + node
        return hashlib.sha256(b"\x01" + pair).digest(), rest[1:]

    try:
        if type(index) is not int or type(count) is not int or not 0 <= index < count:
            return False
        if not isinstance(root, str) or not HEX64.match(root):
            return False
        if not all(isinstance(s, str) and HEX64.match(s) for s in proof):
            return False
        node, rest = up(index, count, list(proof))
    except (SchemaError, ValueError, TypeError):
        return False
    return not rest and node.hex() == root


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------


def _genesis_commits(record, v1_hashes):
    """The genesis commits exactly these v1 seals, and its lists refer to them."""
    leaves = sorted(v1_hashes)
    if len(set(leaves)) != len(leaves):
        _fail("a v1 hash appears twice")
    if record["v1_count"] != len(leaves) or record["v1_root"] != merkle_root(leaves):
        _fail("the genesis does not commit these v1 seals")
    known = set(leaves)
    if not set(record["v1_settled"]) <= known:
        _fail("genesis.v1_settled names a seal that is not a v1 leaf")
    for row in record["withdrawn"]:
        if row["hash"] in known:
            _fail("a withdrawn seal is not a v1 leaf")
        if row["replaced_by"] not in known:
            _fail("withdrawn.replaced_by must be a v1 leaf")


def genesis(v1_hashes, as_of, withdrawn=(), v1_settled=()):
    """The genesis record: commits the v1 seals by their existing hashes, sorted, not re-hashed."""
    leaves = sorted(v1_hashes)
    record = {
        "v": V,
        "kind": "genesis",
        "prev": None,
        "as_of": as_of,
        "v1_count": len(leaves),
        "v1_root": merkle_root(leaves),
        "v1_settled": sorted(v1_settled),
        "withdrawn": sorted(
            ({"hash": row["hash"], "replaced_by": row["replaced_by"]} for row in withdrawn),
            key=lambda row: row["hash"],
        ),
    }
    validate(record)
    _genesis_commits(record, leaves)
    return record


def daily_root(day, hashes, prev_root):
    """The daily root over the log records appended since the previous root, in chain order."""
    record = {
        "v": V,
        "kind": "daily_root",
        "day": day,
        "prev_root": prev_root,
        "first": hashes[0] if hashes else None,
        "head": hashes[-1] if hashes else None,
        "count": len(hashes),
        "root": merkle_root(hashes),
    }
    validate(record)
    return record


# ---------------------------------------------------------------------------
# The chain
# ---------------------------------------------------------------------------


def _check_stamp(record, h, stamped, position, now):
    """A seal's Bitcoin attestation agrees with the sealed_at inside its hash."""
    if stamped is None:
        return
    sealed = _time(record["sealed_at"])
    deadline = _midnight(record["sealed_at"][:10]) + STAMP_LAG
    if h not in stamped:
        if now is not None and _time(now) > deadline:
            _fail(f"record {position}: FAILED, no Bitcoin proof by 00:00 UTC three days after its day")
        return
    at = _time(stamped[h])
    if at < sealed - STAMP_EARLY or at > deadline:
        _fail(f"record {position}: the proof's time is before sealed_at, or after 00:00 UTC three days after its day")


def _midnight(day):
    return datetime.datetime.fromisoformat(day)


def verify_chain(records, v1_hashes, blocked=(), stamped=None, now=None):
    """Check a whole log, genesis first, and return its record hashes in order.

    `v1_hashes` are the public v1 seals the genesis must commit. `stamped`
    maps a record hash to the UTC time of its Bitcoin attestation
    (`YYYY-MM-DDTHH:MM:SSZ`), for the seal proofs the caller has verified. A
    seal sealed on day D must be attested by 00:00 UTC on D+3; one with no
    proof yet fails only when `now` (the verifier's clock) is past that.

    Every record is well formed and each `prev` is the hash of the record
    before it. The genesis is followed at once by one settlement for each v1
    seal it lists as settled. Seal times never go back. A re-seal names a v2
    seal that is unsettled, not yet replaced, made at most 24 hours earlier,
    with the same window end and source; a seal under an open dispute is
    re-sealed only as that dispute's remedy. A seal has one standing
    settlement; a correction names it and an open dispute of it. A dispute is
    opened, then answered by one remedy, then upheld; or rejected with no
    remedy. Nothing is dated before the seal it is about.
    """
    if not records or records[0].get("kind") != "genesis":
        _fail("the log starts with the genesis record")
    validate(records[0], blocked)
    _genesis_commits(records[0], v1_hashes)
    carry = list(records[0]["v1_settled"])
    kinds = {h: "seal" for h in v1_hashes}
    seals = {}  # v2 seals by hash
    replaced, standing, disputes, open_on = set(), {}, {}, {}
    last_time = records[0]["as_of"]
    hashes = []
    for position, record in enumerate(records):
        h = record_hash(record, blocked)
        kind = record["kind"]
        where = f"record {position}"
        if kind not in CHAINED or (kind == "genesis") != (position == 0):
            _fail(f"{where}: a {kind} record does not belong there")
        if position and record["prev"] != hashes[-1]:
            _fail(f"{where}: prev is not the hash of the record before it")
        if h in kinds:
            _fail(f"{where}: the same record appears twice")
        if 1 <= position <= len(carry):
            if kind != "settlement" or record["seal"] != carry[position - 1] or record["supersedes"] is not None:
                _fail(f"{where}: the genesis is followed by the settlements of its v1_settled seals, in that order")
        if kind == "seal":
            if record["sealed_at"] < last_time:
                _fail(f"{where}: sealed_at is earlier than the seal or genesis before it")
            last_time = record["sealed_at"]
            _check_stamp(record, h, stamped, position, now)
            if record["supersedes"] is not None:
                old_hash = record["supersedes"]["seal"]
                old = seals.get(old_hash)
                if old is None or old_hash in replaced or old_hash in standing:
                    _fail(f"{where}: supersedes must name an unsettled v2 seal that is not already replaced")
                if _time(record["sealed_at"]) - _time(old["sealed_at"]) > RESEAL_WINDOW:
                    _fail(f"{where}: a re-seal is made within 24 hours of the seal it replaces")
                same = ("window_end",), ("criteria", "source"), ("criteria", "source_url")
                for path in same:
                    a, b = record, old
                    for key in path:
                        a, b = a[key], b[key]
                    if a != b:
                        _fail(f"{where}: a re-seal keeps the same {'.'.join(path)}")
                answering = record["supersedes"]["dispute"]
                if answering != open_on.get(old_hash):
                    _fail(f"{where}: a seal under an open dispute is re-sealed only as that dispute's remedy")
                if answering is not None:
                    if disputes[answering]["remedy"] is not None:
                        _fail(f"{where}: the dispute already has a remedy")
                    disputes[answering]["remedy"] = h
                replaced.add(old_hash)
            seals[h] = record
        if kind == "settlement":
            seal = record["seal"]
            if kinds.get(seal) != "seal":
                _fail(f"{where}: settlement.seal is not an earlier seal")
            earliest = seals[seal]["sealed_at"][:10] if seal in seals else FLOOR
            if min([record["settled"]] + [read["date"] for read in record["evidence"]]) < earliest:
                _fail(f"{where}: a settlement or its evidence is dated before the seal")
            if seal in carry and position > len(carry) and seal not in standing:
                _fail(f"{where}: a v1 settlement was not carried over")
            correction = record["supersedes"]
            if correction is None:
                if seal in standing:
                    _fail(f"{where}: the seal is already settled; a correction names what it replaces")
            else:
                dispute = disputes.get(correction["dispute"])
                if dispute is None or dispute["closed"]:
                    _fail(f"{where}: supersedes.dispute is not an open dispute")
                if dispute["remedy"] is not None:
                    _fail(f"{where}: the dispute already has a remedy")
                if standing.get(seal) != correction["settlement"]:
                    _fail(f"{where}: supersedes.settlement is not the seal's standing settlement")
                if dispute["target"] != (correction["settlement"] or seal):
                    _fail(f"{where}: supersedes.dispute is not a dispute of what this replaces")
                dispute["remedy"] = h
            standing[seal] = h
        if kind == "dispute":
            target = record["target"]
            if record["status"] == "opened":
                if kinds.get(target) not in ("seal", "settlement"):
                    _fail(f"{where}: dispute.target is not an earlier seal or settlement")
                if kinds[target] == "settlement" and target not in standing.values():
                    _fail(f"{where}: dispute.target is a settlement that no longer stands")
                if target in open_on:
                    _fail(f"{where}: that record already has an open dispute")
                disputes[h] = {"target": target, "closed": False, "remedy": None}
                open_on[target] = h
            else:
                dispute = disputes.get(record["opens"])
                if dispute is None or dispute["target"] != target:
                    _fail(f"{where}: opens is not the entry that opened this dispute")
                if dispute["closed"]:
                    _fail(f"{where}: the dispute is already closed")
                if record["status"] == "upheld" and (dispute["remedy"] is None or record["remedy"] != dispute["remedy"]):
                    _fail(f"{where}: an upheld dispute names the remedy that answered it, recorded after it opened")
                if record["status"] == "rejected" and dispute["remedy"] is not None:
                    _fail(f"{where}: a dispute that was answered by a remedy is not rejected")
                dispute["closed"] = True
                del open_on[target]
        kinds[h] = kind
        hashes.append(h)
    return hashes


def find_forks(records):
    """Every `prev` that more than one distinct record names, with those records' hashes.

    Two stamped records that share one `prev` are two versions of the log.
    """
    by_prev = {}
    for record in records:
        if record.get("kind") in CHAINED and record.get("prev") is not None:
            by_prev.setdefault(record["prev"], set()).add(hashlib.sha256(canonical_bytes(record)).hexdigest())
    return {prev: sorted(hashes) for prev, hashes in by_prev.items() if len(hashes) > 1}


def _dates(record):
    """Every date inside a record that says when something happened (never window_end)."""
    kind = record["kind"]
    if kind == "genesis":
        return [record["as_of"][:10]]
    if kind == "seal":
        market = record["baseline"]["market"]
        return [record["sealed_at"][:10]] + ([market["as_of"][:10]] if market else [])
    if kind == "settlement":
        return [record["settled"]] + [read["date"] for read in record["evidence"]]
    return []


def _witnessed(times, h, deadline, now):
    """Whether a root met a deadline: its time is on or before it, or it is not due yet."""
    if h in times:
        return _time(times[h]) <= deadline
    return now is not None and _time(now) <= deadline


def verify_roots(roots, records, committed=None, stamped=None, now=None):
    """Check the daily roots, oldest first, against the log they cover.

    Each root names the root before it, its day is later than the last, it
    starts at the record after the previous root's head (the first at the
    genesis), `count`, `head` and `root` match the records it covers, no
    covered record carries a date after the root's day, no seal belongs to a
    day an earlier root already closed, and a re-seal is under the same root
    as the seal it replaces, or the next one.

    `committed` maps a root record's hash to the time of the public git commit
    that carries it (read from the repository's history); with it, every root
    of day D must be committed by 01:00 UTC on D+1. `stamped` maps a root
    record's hash to the time of its Bitcoin attestation; with it, every root
    must be attested by 00:00 UTC on D+3. A root past a deadline has failed. A
    root with no time yet passes only when `now` (the verifier's clock) is
    given and the deadline has not come.
    """
    hashes = [hashlib.sha256(canonical_bytes(record)).hexdigest() for record in records]
    position, previous_hash, previous_day = 0, None, None
    under = {}  # seal hash -> number of the root that covers it
    for number, root in enumerate(roots):
        where = f"root {number}"
        h = record_hash(root)
        if root["kind"] != "daily_root":
            _fail(f"{where}: not a daily_root record")
        if root["prev_root"] != previous_hash:
            _fail(f"{where}: prev_root is not the hash of the root before it")
        if previous_day is not None and root["day"] <= previous_day:
            _fail(f"{where}: day must be later than the root before it")
        covered = hashes[position : position + root["count"]]
        if len(covered) != root["count"] or root["first"] != covered[0]:
            _fail(f"{where}: first is not the record after the previous root's head")
        if root["head"] != covered[-1] or root["root"] != merkle_root(covered):
            _fail(f"{where}: count, head or root does not match the records it covers")
        for record, record_hash_ in zip(records[position : position + root["count"]], covered):
            if any(date > root["day"] for date in _dates(record)):
                _fail(f"{where}: a record it covers is dated after {root['day']}")
            if record["kind"] != "seal":
                continue
            under[record_hash_] = number
            replaces = record["supersedes"] and record["supersedes"]["seal"]
            if replaces in under and number - under[replaces] > 1:
                _fail(f"{where}: a re-seal is under the same daily root as the seal it replaces, or the next")
            if previous_day is not None and record["sealed_at"][:10] <= previous_day:
                _fail(f"{where}: a seal it covers belongs to a day an earlier root closed")
        day = _midnight(root["day"])
        if committed is not None and not _witnessed(committed, h, day + COMMIT_LAG, now):
            _fail(f"{where}: not in a public git commit by 01:00 UTC on the day after {root['day']}")
        if stamped is not None and not _witnessed(stamped, h, day + STAMP_LAG, now):
            _fail(f"{where}: FAILED, not attested on Bitcoin by 00:00 UTC three days after {root['day']}")
        position += root["count"]
        previous_hash, previous_day = h, root["day"]
    return position
