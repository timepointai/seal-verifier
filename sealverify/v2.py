"""Building blocks for the v2 seal format (draft; not served by the feed yet).

Only the pieces a verifier needs: a record's hash and the RFC 6962 Merkle
tree used by the genesis record (over the v1 hashes, sorted) and by daily
roots (over record hashes in chain order). The chain checks that use them are
not wired into `verify.CHECKS[2]` yet.
"""

import hashlib

from .jcs import canonicalize


def record_hash(record):
    """SHA-256 of the record's RFC 8785 canonical JSON, as 64 lowercase hex."""
    return hashlib.sha256(canonicalize(record).encode("utf-8")).hexdigest()


def _leaf(hash_hex):
    return hashlib.sha256(b"\x00" + bytes.fromhex(hash_hex)).digest()


def _split(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _root(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return hashlib.sha256(b"\x01" + _root(leaves[:k]) + _root(leaves[k:])).digest()


def merkle_root(hashes):
    """RFC 6962 section 2.1 root over 32-byte hashes given as hex, in the order given."""
    if not hashes:
        raise ValueError("a Merkle root needs at least one leaf")
    return _root([_leaf(h) for h in hashes]).hex()


def verify_inclusion(hash_hex, index, count, path, root):
    """True when `path` (sibling hashes, leaf upward) puts `hash_hex` at `index` of a `count`-leaf tree."""
    if not 0 <= index < count:
        return False
    siblings = list(path)

    def up(i, n):
        if n == 1:
            return _leaf(hash_hex)
        k = _split(n)
        node = up(i, k) if i < k else up(i - k, n - k)
        if not siblings:
            raise ValueError("path too short")
        sibling = bytes.fromhex(siblings.pop(0))
        return hashlib.sha256(b"\x01" + (node + sibling if i < k else sibling + node)).digest()

    try:
        node = up(index, count)
    except ValueError:
        return False
    return not siblings and node.hex() == root


def check_chain(records):
    """Problems with a log in order: each record's `prev` must be the hash of the one before."""
    problems = []
    previous = None
    for position, record in enumerate(records):
        if record.get("prev") != previous:
            problems.append(f"record {position}: prev is {record.get('prev')!r}, expected {previous!r}")
        previous = record_hash(record)
    return problems
