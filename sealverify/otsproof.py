# Copied unchanged from Timepoint's seal tooling (scripts/seal/otsproof.py): detached OpenTimestamps proofs.
"""Detached OpenTimestamps proofs.

A calendar's POST /digest reply is a timestamp of the file digest, with no
file header. The `ots` client opens only the detached form: magic, version,
SHA-256, the 32-byte digest, then that timestamp. An upgrade fetches
`{pending-uri}/timestamp/{commitment}` for the message at that attestation
and merges the reply into the same tree. Replacing the file with the reply
would drop the path from the digest back to that commitment.
"""

import urllib.error

from opentimestamps.calendar import (
    DEFAULT_CALENDAR_WHITELIST,
    CommitmentNotFoundError,
    RemoteCalendar,
)
from opentimestamps.core.notary import PendingAttestation
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.serialize import (
    BadMagicError,
    BytesDeserializationContext,
    BytesSerializationContext,
    DeserializationError,
)
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp


MAX_REPLY_BYTES = 10000
MAX_FETCHES = 16


def _timestamp_bytes(timestamp):
    ctx = BytesSerializationContext()
    timestamp.serialize(ctx)
    return ctx.getbytes()


def load_timestamp(raw, digest):
    """Read a raw calendar reply or a detached proof for this digest."""
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != 32:
        raise ValueError("digest must be 32 bytes")
    digest = bytes(digest)
    if not raw:
        raise ValueError("proof is empty")
    try:
        if raw.startswith(DetachedTimestampFile.HEADER_MAGIC):
            detached = DetachedTimestampFile.deserialize(BytesDeserializationContext(raw))
            if type(detached.file_hash_op) is not OpSHA256:
                raise ValueError("detached proof must use SHA-256")
            if detached.file_digest != digest:
                raise ValueError("detached proof digest does not match the seal hash")
            return detached.timestamp
        return Timestamp.deserialize(BytesDeserializationContext(raw), digest)
    except (BadMagicError, DeserializationError) as error:
        raise ValueError("proof is not an OpenTimestamps timestamp of this digest") from error


def detached_bytes(digest, timestamp):
    """Serialize a timestamp as a detached proof of this digest."""
    if timestamp.msg != bytes(digest):
        raise ValueError("timestamp is not for this digest")
    ctx = BytesSerializationContext()
    DetachedTimestampFile(OpSHA256(), timestamp).serialize(ctx)
    return ctx.getbytes()


def wrap_calendar_reply(raw, digest):
    """Turn a calendar reply (or an existing detached proof) into detached bytes."""
    return detached_bytes(digest, load_timestamp(raw, digest))


def _pending_nodes(timestamp):
    if any(isinstance(attestation, PendingAttestation) for attestation in timestamp.attestations):
        yield timestamp
    for child in timestamp.ops.values():
        yield from _pending_nodes(child)


def upgrade_timestamp(timestamp, fetch, whitelist=None):
    """Merge whitelist calendar upgrades into pending attestations.

    `fetch(uri, commitment)` returns the calendar's timestamp bytes, or None
    when the commitment is not attested yet. Returns True when the tree gains
    an attestation.
    """
    if whitelist is None:
        whitelist = DEFAULT_CALENDAR_WHITELIST
    changed = False
    seen = set()
    while len(seen) < MAX_FETCHES:
        progress = False
        pending = [
            (node, attestation)
            for node in _pending_nodes(timestamp)
            for attestation in node.attestations
            if isinstance(attestation, PendingAttestation)
        ]
        for node, attestation in pending:
            uri = attestation.uri
            if not uri.startswith("https://") or uri not in whitelist:
                continue
            key = (uri, node.msg)
            if key in seen:
                continue
            if len(seen) >= MAX_FETCHES:
                break
            seen.add(key)
            reply = fetch(uri, node.msg)
            if not reply:
                continue
            if len(reply) > MAX_REPLY_BYTES:
                raise ValueError("calendar upgrade reply exceeded 10000 bytes")
            upgraded = Timestamp.deserialize(BytesDeserializationContext(reply), node.msg)
            before = set(timestamp.all_attestations())
            node.merge(upgraded)
            if set(timestamp.all_attestations()) != before:
                changed = True
                progress = True
        if not progress:
            break
    return changed


def fetch_calendar(uri, commitment, timeout=30):
    """GET `{uri}/timestamp/{commitment}` from a whitelisted https calendar."""
    if not isinstance(uri, str) or not uri.startswith("https://") or uri not in DEFAULT_CALENDAR_WHITELIST:
        raise ValueError("calendar URI is not a whitelisted https calendar")
    try:
        stamp = RemoteCalendar(uri).get_timestamp(commitment, timeout=timeout)
    except CommitmentNotFoundError:
        return None
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise
    reply = _timestamp_bytes(stamp)
    if len(reply) > MAX_REPLY_BYTES:
        raise ValueError("calendar upgrade reply exceeded 10000 bytes")
    return reply
