"""Read the public v2 seal log (GET /public/v1/log) and check it with the reference rules (sealv2.py).

Every served item must be self-consistent (its hash is the SHA-256 of its
canonical text, its seq and prev are where the chain puts them), and the whole
log must pass sealv2.verify_chain against the public v1 seals the genesis
commits. Roots are then checked against these records with sealv2.verify_roots.
"""

import hashlib

from . import sealv2
from .feed import FeedError, NotFound
from .jcs import canonicalize, load_json

LOG_PATH = "/public/v1/log"
MAX_PAGES = 100000


class LogError(ValueError):
    pass


class Chain:
    def __init__(self, items, records, hashes, v1_hashes):
        self.items = items
        self.records = records
        self.hashes = hashes
        self.v1_hashes = v1_hashes
        self.index = {h: i for i, h in enumerate(hashes)}


def fetch_log(feed):
    """Every served log item in seq order, or None when the log is 404 (not live yet)."""
    items = []
    path = LOG_PATH
    last = None
    for _ in range(MAX_PAGES):
        try:
            page = feed.get_json(path)
        except NotFound:
            if not items:
                return None
            raise
        if not isinstance(page, dict) or not isinstance(page.get("items"), list):
            raise FeedError(f"{path}: response is not {{items: [...]}}")
        items.extend(page["items"])
        after = page.get("next_after")
        if after is None:
            return items
        if type(after) is not int or (last is not None and after <= last):
            raise FeedError(f"{path}: next_after {after!r} does not move forward")
        last = after
        path = f"{LOG_PATH}?after={after}"
    raise FeedError(f"{LOG_PATH}: more than {MAX_PAGES} pages")


def parse_items(items):
    """The records of the served items, after checking each item against its own canonical text."""
    records = []
    previous = None
    for position, item in enumerate(items):
        where = f"log item {position}"
        if not isinstance(item, dict):
            raise LogError(f"{where}: not an object")
        if item.get("seq") != position:
            raise LogError(f"{where}: seq is {item.get('seq')!r}, expected {position} (the log has a gap or is out of order)")
        canonical = item.get("canonical")
        if not isinstance(canonical, str):
            raise LogError(f"{where}: no canonical text")
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if item.get("hash") != digest:
            raise LogError(f"{where}: hash {item.get('hash')!r} is not the SHA-256 of its canonical text ({digest})")
        try:
            record = load_json(canonical)
        except ValueError as error:
            raise LogError(f"{where}: canonical text is not JSON: {error}") from error
        if canonicalize(record) != canonical:
            raise LogError(f"{where}: canonical text is not RFC 8785 canonical JSON")
        if not isinstance(record, dict) or item.get("kind") != record.get("kind"):
            raise LogError(f"{where}: served kind {item.get('kind')!r} is not the record's")
        if item.get("prev") != record.get("prev") or record.get("prev") != previous:
            raise LogError(f"{where}: prev is not the hash of the item before it")
        records.append(record)
        previous = digest
    return records


def v1_hashes(seals, records):
    """The public v1 seals the genesis must commit: every listed seal that is not a v2 seal or withdrawn."""
    v2 = {hashlib.sha256(canonicalize(r).encode("utf-8")).hexdigest() for r in records if r.get("kind") == "seal"}
    withdrawn = set()
    if records and records[0].get("kind") == "genesis":
        withdrawn = {row.get("hash") for row in records[0].get("withdrawn") or [] if isinstance(row, dict)}
    found = set()
    for seal in seals:
        h = (seal.get("hash") or "").removeprefix("sha256:")
        if h and h not in v2 and h not in withdrawn:
            found.add(h)
    return sorted(found)


def load_chain(feed):
    """The verified chain, or None when the log is not live. Raises LogError/SchemaError/FeedError."""
    items = fetch_log(feed)
    if items is None:
        return None
    records = parse_items(items)
    if not records or records[0].get("kind") != "genesis":
        raise LogError("the log does not start with the genesis record")
    v1 = v1_hashes(feed.seals(), records)
    hashes = sealv2.verify_chain(records, v1)
    return Chain(items, records, hashes, v1)
