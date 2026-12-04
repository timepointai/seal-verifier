"""Copied from Timepoint's seal tooling (scripts/seal/test_otsproof.py); the upgrade.py file test is dropped."""

import pathlib
import subprocess
import sys
import tempfile
import unittest

try:
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
    from opentimestamps.core.op import OpAppend
    from opentimestamps.core.serialize import BytesDeserializationContext, BytesSerializationContext
    from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp
    from sealverify.otsproof import detached_bytes, load_timestamp, upgrade_timestamp, wrap_calendar_reply
except ImportError:
    detached_bytes = None


ALICE = "https://alice.btc.calendar.opentimestamps.org"
EVIL = "https://evil.example/calendar"
HEIGHT = 972200


def serialize_timestamp(timestamp):
    ctx = BytesSerializationContext()
    timestamp.serialize(ctx)
    return ctx.getbytes()


def pending_on_child(digest):
    """A calendar-shaped reply: the pending attestation sits past an append, not on the digest."""
    stamp = Timestamp(digest)
    child = stamp.ops.add(OpAppend(b"abcdefgh"))
    child.attestations.add(PendingAttestation(ALICE))
    return stamp, child


@unittest.skipUnless(detached_bytes, "pip install -r requirements.txt to check OpenTimestamps proofs")
class OtsProofTests(unittest.TestCase):
    def test_wrap_writes_detached_form_for_the_digest(self):
        digest = bytes(range(32))
        stamp, _child = pending_on_child(digest)
        wrapped = wrap_calendar_reply(serialize_timestamp(stamp), digest)
        self.assertTrue(wrapped.startswith(DetachedTimestampFile.HEADER_MAGIC))
        detached = DetachedTimestampFile.deserialize(BytesDeserializationContext(wrapped))
        self.assertEqual(detached.file_digest, digest)
        self.assertTrue(any(isinstance(item, PendingAttestation) for _msg, item in detached.timestamp.all_attestations()))

    def test_garbage_and_mismatched_digest_are_rejected(self):
        digest = bytes(range(32))
        stamp, _child = pending_on_child(digest)
        wrapped = wrap_calendar_reply(serialize_timestamp(stamp), digest)
        with self.assertRaises(ValueError):
            load_timestamp(b"ots-proof", digest)
        with self.assertRaises(ValueError):
            load_timestamp(wrapped, b"\xff" * 32)

    def test_upgrade_merges_the_commitment_and_keeps_the_digest_path(self):
        digest = bytes(range(32))
        stamp, child = pending_on_child(digest)
        fetched = []

        def fetch(uri, commitment):
            fetched.append((uri, commitment))
            upgraded = Timestamp(commitment)
            upgraded.attestations.add(BitcoinBlockHeaderAttestation(HEIGHT))
            return serialize_timestamp(upgraded)

        self.assertTrue(upgrade_timestamp(stamp, fetch))
        self.assertEqual(fetched, [(ALICE, child.msg)])
        self.assertNotEqual(child.msg, digest)
        proof = detached_bytes(digest, stamp)
        detached = DetachedTimestampFile.deserialize(BytesDeserializationContext(proof))
        self.assertEqual(detached.file_digest, digest)
        heights = [
            attestation.height
            for _msg, attestation in detached.timestamp.all_attestations()
            if isinstance(attestation, BitcoinBlockHeaderAttestation)
        ]
        self.assertEqual(heights, [HEIGHT])
        self.assertTrue(detached.timestamp.ops)

    def test_upgrade_does_not_fetch_off_whitelist_or_plain_http(self):
        digest = b"\x11" * 32
        stamp = Timestamp(digest)
        stamp.attestations.add(PendingAttestation(EVIL))
        stamp.attestations.add(PendingAttestation("http://alice.btc.calendar.opentimestamps.org"))
        fetched = []
        self.assertFalse(upgrade_timestamp(stamp, lambda uri, commitment: fetched.append(uri)))
        self.assertEqual(fetched, [])

    def test_official_client_reads_the_detached_proof(self):
        ots = pathlib.Path(sys.executable).with_name("ots")
        if not ots.exists():
            self.skipTest("ots client is not installed next to this interpreter")
        digest = bytes(range(32))
        stamp, _child = pending_on_child(digest)
        upgrade_timestamp(stamp, lambda _uri, commitment: _bitcoin_reply(commitment))
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "sample.ots"
            path.write_bytes(detached_bytes(digest, stamp))
            info = subprocess.run([str(ots), "info", str(path)], capture_output=True, text=True)
            self.assertEqual(info.returncode, 0, info.stderr)
            self.assertIn(digest.hex(), info.stdout)
            self.assertIn(f"BitcoinBlockHeaderAttestation({HEIGHT})", info.stdout)
            verify = subprocess.run(
                [str(ots), "--no-bitcoin", "verify", "-d", digest.hex(), str(path)],
                capture_output=True,
                text=True,
            )
            combined = verify.stdout + verify.stderr
            self.assertNotIn("not a timestamp", combined.lower())
            self.assertNotIn("does not match", combined.lower())
            self.assertIn(str(HEIGHT), combined)


def _bitcoin_reply(commitment):
    upgraded = Timestamp(commitment)
    upgraded.attestations.add(BitcoinBlockHeaderAttestation(HEIGHT))
    return serialize_timestamp(upgraded)


if __name__ == "__main__":
    unittest.main()
