"""Bitcoin block headers, read from public block explorers and checked locally.

An OpenTimestamps proof ends in "this message is the Merkle root of Bitcoin
block N". To accept that without running a Bitcoin node, we fetch block N's
80-byte header from public explorers, check that the header hashes to the
block hash the explorer reports for that height, and read the Merkle root and
time out of the header ourselves. When more than one explorer answers they
must agree. Trusting the explorers for "this is the block at height N" is the
one assumption a full node would remove; pass --no-bitcoin to skip this step
and check the header yourself.
"""

import datetime
import hashlib
import struct
import urllib.error
import urllib.request

from .feed import USER_AGENT

EXPLORERS = (
    "https://blockstream.info/api",
    "https://mempool.space/api",
)


class BlockError(Exception):
    pass


class BlockHeader:
    def __init__(self, height, raw):
        if len(raw) != 80:
            raise BlockError(f"block {height}: header is {len(raw)} bytes, not 80")
        self.height = height
        self.raw = raw
        self.merkle_root = raw[36:68]  # internal byte order, as OpenTimestamps commits to it
        self.time = struct.unpack("<I", raw[68:72])[0]
        self.hash = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()

    @property
    def time_utc(self):
        return datetime.datetime.fromtimestamp(self.time, tz=datetime.timezone.utc)


def _get_text(url, timeout):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read(4096).decode("ascii").strip()


class ExplorerHeaders:
    """Header source backed by public Esplora-style explorers."""

    def __init__(self, explorers=EXPLORERS, timeout=20):
        self.explorers = tuple(explorers)
        self.timeout = timeout
        self._cache = {}

    def fetch(self, explorer, height):
        block_hash = _get_text(f"{explorer}/block-height/{height}", self.timeout)
        header = BlockHeader(height, bytes.fromhex(_get_text(f"{explorer}/block/{block_hash}/header", self.timeout)))
        if header.hash != block_hash:
            raise BlockError(f"{explorer}: header for block {height} does not hash to {block_hash}")
        return header

    def header(self, height):
        """The header at `height`, and the explorers that served it. Raises BlockError."""
        if height in self._cache:
            return self._cache[height]
        found = []
        errors = []
        for explorer in self.explorers:
            try:
                found.append((explorer, self.fetch(explorer, height)))
            except (BlockError, urllib.error.URLError, OSError, ValueError) as error:
                errors.append(f"{explorer}: {error}")
        if not found:
            raise BlockError(f"no explorer served block {height} ({'; '.join(errors)})")
        hashes = {header.hash for _explorer, header in found}
        if len(hashes) > 1:
            raise BlockError(f"explorers disagree on block {height}: {sorted(hashes)}")
        result = (found[0][1], [explorer for explorer, _header in found])
        self._cache[height] = result
        return result


class FixedHeaders:
    """Header source from known raw headers (tests, or a header you checked on your own node)."""

    def __init__(self, headers):
        self._headers = {int(height): bytes.fromhex(raw) if isinstance(raw, str) else raw for height, raw in headers.items()}

    def header(self, height):
        if height not in self._headers:
            raise BlockError(f"block {height} is not in the fixed header set")
        return BlockHeader(height, self._headers[height]), ["fixed"]
