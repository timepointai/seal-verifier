"""The GitHub API, for the witness commits (standard library only).

The witness creates each commit through the API (GraphQL createCommitOnBranch)
with no author, committer or date of its own, so GitHub writes the commit,
stamps its time and signs it with its own key (committer "GitHub", login
web-flow). The roots check reads those commits back from the API and accepts
only ones GitHub reports as verified and signed by web-flow.
"""

import base64
import datetime
import json
import os
import re
import urllib.error
import urllib.request

from .feed import USER_AGENT

API = "https://api.github.com"
WEB_FLOW = "web-flow"
WEB_FLOW_EMAIL = "noreply@github.com"
MAX_PAGES = 200

CREATE_COMMIT = """
mutation($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) { commit { oid committedDate } }
}
"""


class GitHubError(Exception):
    pass


def _time(value):
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(datetime.timezone.utc)


class WitnessCommit:
    """What GitHub says about one commit."""

    def __init__(self, sha, verified, reason, login, committer_email, date, verified_at):
        self.sha = sha
        self.verified = verified
        self.reason = reason
        self.login = login
        self.committer_email = committer_email
        self.date = date
        self.verified_at = verified_at

    @classmethod
    def from_api(cls, item):
        commit = item.get("commit") or {}
        verification = commit.get("verification") or {}
        committer = commit.get("committer") or {}
        return cls(
            sha=item.get("sha"),
            verified=verification.get("verified") is True,
            reason=verification.get("reason"),
            login=(item.get("committer") or {}).get("login"),
            committer_email=committer.get("email"),
            date=_time(committer["date"]) if committer.get("date") else None,
            verified_at=_time(verification["verified_at"]) if verification.get("verified_at") else None,
        )

    @property
    def signed_by_github(self):
        return self.verified and self.login == WEB_FLOW and self.committer_email == WEB_FLOW_EMAIL

    @property
    def time(self):
        """GitHub's time for the commit: the later of its commit date and when GitHub verified the signature."""
        times = [t for t in (self.date, self.verified_at) if t is not None]
        return max(times) if times else None


class GitHub:
    def __init__(self, token=None, api=API, timeout=30):
        self.token = token if token is not None else os.environ.get("GITHUB_TOKEN") or None
        self.api = api.rstrip("/")
        self.timeout = timeout

    def _request(self, method, url, body=None):
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8")), response.headers
        except urllib.error.HTTPError as error:
            raise GitHubError(f"{method} {url}: HTTP {error.code}") from error
        except (urllib.error.URLError, OSError, ValueError) as error:
            raise GitHubError(f"{method} {url}: {error}") from error

    def commits(self, repo, branch="main", path="roots"):
        """sha -> WitnessCommit for every commit on `branch` that touches `path`."""
        url = f"{self.api}/repos/{repo}/commits?sha={branch}&path={path}&per_page=100"
        found = {}
        for _ in range(MAX_PAGES):
            page, headers = self._request("GET", url)
            if not isinstance(page, list):
                raise GitHubError(f"{url}: not a list of commits")
            for item in page:
                commit = WitnessCommit.from_api(item)
                found[commit.sha] = commit
            match = re.search(r'<([^>]+)>;\s*rel="next"', headers.get("Link") or "")
            if not match:
                return found
            url = match.group(1)
        raise GitHubError(f"more than {MAX_PAGES} pages of commits")

    def create_commit(self, repo, branch, expected_head, headline, files):
        """Commit `files` ({path: bytes}) on `branch` on top of `expected_head`; returns the new commit's oid."""
        variables = {
            "input": {
                "branch": {"repositoryNameWithOwner": repo, "branchName": branch},
                "expectedHeadOid": expected_head,
                "message": {"headline": headline},
                "fileChanges": {
                    "additions": [
                        {"path": path, "contents": base64.b64encode(content).decode("ascii")}
                        for path, content in sorted(files.items())
                    ]
                },
            }
        }
        body, _ = self._request("POST", f"{self.api}/graphql", {"query": CREATE_COMMIT, "variables": variables})
        if body.get("errors"):
            raise GitHubError("createCommitOnBranch: " + "; ".join(e.get("message", "?") for e in body["errors"]))
        try:
            return body["data"]["createCommitOnBranch"]["commit"]["oid"]
        except (KeyError, TypeError) as error:
            raise GitHubError(f"createCommitOnBranch: unexpected reply {body!r}") from error
