"""Read the public Timepoint seal feed over HTTPS. No credentials, no cookies."""

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from . import __version__

DEFAULT_BASE = "https://app.timepointai.com"
USER_AGENT = f"seal-verifier/{__version__} (+https://github.com/timepointai/seal-verifier)"
MAX_BODY = 2_000_000
RETRIES = 4


class FeedError(Exception):
    """The feed could not be read (network, HTTP status or bad JSON)."""


class NotFound(FeedError):
    pass


class Feed:
    """GETs against one public base URL, with a polite retry on 429."""

    def __init__(self, base=DEFAULT_BASE, timeout=30):
        self.base = base.rstrip("/")
        self.timeout = timeout

    def url(self, path):
        if path.startswith("https://") or path.startswith("http://"):
            return path
        return self.base + "/" + path.lstrip("/")

    def get_bytes(self, path):
        url = self.url(path)
        for attempt in range(RETRIES + 1):
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    body = response.read(MAX_BODY + 1)
                    if len(body) > MAX_BODY:
                        raise FeedError(f"{url}: response is larger than {MAX_BODY} bytes")
                    return body
            except urllib.error.HTTPError as error:
                if error.code == 404:
                    raise NotFound(f"{url}: 404 not found") from error
                if error.code == 429 and attempt < RETRIES:
                    time.sleep(_retry_after(error.headers))
                    continue
                raise FeedError(f"{url}: HTTP {error.code}") from error
            except (urllib.error.URLError, TimeoutError, OSError) as error:
                if attempt < RETRIES:
                    time.sleep(1 + attempt)
                    continue
                raise FeedError(f"{url}: {error}") from error
        raise FeedError(f"{url}: gave up after {RETRIES} retries")

    def get_json(self, path):
        body = self.get_bytes(path)
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise FeedError(f"{self.url(path)}: response is not JSON") from error

    def seal(self, seal_id):
        return self.get_json(f"/public/v1/seals/{urllib.parse.quote(seal_id, safe='')}")

    def seals(self):
        """Every seal in the public list, following `next` if the feed ever pages."""
        items = []
        path = "/public/v1/seals"
        seen = set()
        while path and path not in seen:
            seen.add(path)
            page = self.get_json(path)
            if isinstance(page, list):
                return items + page
            if not isinstance(page, dict) or not isinstance(page.get("items"), list):
                raise FeedError("the seal list is not {items: [...]}")
            items.extend(page["items"])
            nxt = page.get("next")
            path = nxt if isinstance(nxt, str) and nxt else None
        return items


def _retry_after(headers):
    for name in ("retry-after", "x-ratelimit-reset"):
        value = headers.get(name) if headers else None
        try:
            seconds = float(value)
        except (TypeError, ValueError):
            continue
        return min(max(seconds, 1.0), 60.0)
    return 5.0
