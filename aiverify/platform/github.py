"""The few GitHub calls the platform needs, with nothing but the standard library.

A repository is only ever read into memory: no checkout, no git hooks, no files written where an archive
says so. Its code is parsed, never run.
"""

from __future__ import annotations

import base64
import json
import re
import tarfile
import urllib.error
import urllib.parse
import urllib.request

REPO = re.compile(r"(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9-]{1,39})/([\w.-]{1,100}?)(?:\.git)?/?$")
MAX_ARCHIVE = 150_000_000       # compressed bytes read
MAX_UNPACKED = 1_500_000_000    # total size the archive may claim (decompression bombs)
MAX_PYTHON = 40_000_000
MAX_FILE = 1_500_000
MAX_FILES = 6_000


class GitHubError(Exception):
    """A message that is safe and useful to show to the user."""


def parse_repo(url: str) -> tuple[str, str]:
    m = REPO.match(url.strip())
    if not m or m[2] in (".", ".."):
        raise GitHubError("Enter a GitHub repository address such as https://github.com/owner/name")
    return m[1], m[2]


class _DropTokenOnRedirect(urllib.request.HTTPRedirectHandler):
    """Archives redirect to another host, which must not receive the token."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(req.full_url).netloc:
            new.headers.pop("Authorization", None)
        return new


class _Limited:
    """Stops reading an archive that is too large, whatever its headers say."""

    def __init__(self, raw, limit: int):
        self.raw, self.left = raw, limit

    def read(self, n=-1):
        data = self.raw.read(min(n, self.left + 1) if n >= 0 else self.left + 1)
        self.left -= len(data)
        if self.left < 0:
            raise GitHubError("The repository is too large to scan here")
        return data


class GitHub:
    def __init__(self, token: str | None = None, api: str = "https://api.github.com"):
        self.token, self.api = token, api.rstrip("/")
        self._open = urllib.request.build_opener(_DropTokenOnRedirect).open

    def _request(self, method: str, path: str, body: dict | None = None, timeout: int = 30):
        req = urllib.request.Request(
            self.api + path, method=method, data=json.dumps(body).encode() if body is not None else None,
            headers={"Accept": "application/vnd.github+json", "User-Agent": "aiverify",
                     "X-GitHub-Api-Version": "2022-11-28",
                     **({"Content-Type": "application/json"} if body is not None else {}),
                     **({"Authorization": f"Bearer {self.token}"} if self.token else {})})
        try:
            return self._open(req, timeout=timeout)
        except urllib.error.HTTPError as exc:
            raise GitHubError(self._explain(exc)) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise GitHubError("GitHub could not be reached") from None

    def _explain(self, exc: urllib.error.HTTPError) -> str:
        if exc.code in (403, 429) and exc.headers.get("X-RateLimit-Remaining") == "0":
            return "GitHub's request limit is used up. Try again later"
        if exc.code == 401:
            return "GitHub rejected the access token"
        if exc.code == 403:
            return "The access token is not allowed to do this"
        if exc.code == 404:
            return "Repository not found, or not accessible to this server"
        try:
            detail = json.loads(exc.read(10_000)).get("message", "")
        except (ValueError, AttributeError):
            detail = ""
        return f"GitHub answered {exc.code}" + (f": {detail}" if detail else "")

    def _json(self, method: str, path: str, body: dict | None = None) -> dict:
        with self._request(method, path, body) as r:
            return json.load(r)

    def latest(self, owner: str, name: str) -> tuple[str, str]:
        """(default branch, its newest commit)"""
        branch = self._json("GET", f"/repos/{owner}/{name}")["default_branch"]
        head = self._json("GET", f"/repos/{owner}/{name}/commits/{urllib.parse.quote(branch, safe='')}")
        return branch, head["sha"]

    def python_files(self, owner: str, name: str, sha: str, keep) -> dict[str, str]:
        """{path: source} of the Python files that keep(path) accepts, read from the archive in memory."""
        files, unpacked, python = {}, 0, 0
        with self._request("GET", f"/repos/{owner}/{name}/tarball/{sha}", timeout=120) as r:
            try:
                with tarfile.open(fileobj=_Limited(r, MAX_ARCHIVE), mode="r|gz") as tar:
                    for member in tar:
                        unpacked += member.size
                        path = member.name.partition("/")[2]  # inside one top-level folder
                        if unpacked > MAX_UNPACKED:
                            raise GitHubError("The repository is too large to scan here")
                        if not member.isfile() or not path.endswith(".py") or member.size > MAX_FILE \
                                or path.startswith("/") or ".." in path.split("/") or not keep(path):
                            continue
                        python += member.size
                        if python > MAX_PYTHON or len(files) >= MAX_FILES:
                            raise GitHubError("The repository has too much Python code to scan here")
                        try:
                            files[path] = tar.extractfile(member).read().decode("utf-8")
                        except UnicodeDecodeError:
                            pass
            except (tarfile.TarError, EOFError, OSError):
                raise GitHubError("GitHub sent an unreadable archive") from None
        return files

    def open_pull_request(self, owner: str, name: str, *, base: str, sha: str, branch: str, path: str,
                          content: str, title: str, body: str) -> str:
        """One commit with one changed file on a new branch cut from the scanned commit."""
        repo = f"/repos/{owner}/{name}"
        self._json("POST", f"{repo}/git/refs", {"ref": f"refs/heads/{branch}", "sha": sha})
        where = f"{repo}/contents/{urllib.parse.quote(path)}"
        blob = self._json("GET", f"{where}?ref={urllib.parse.quote(branch, safe='')}")["sha"]
        self._json("PUT", where, {"message": title, "content": base64.b64encode(content.encode("utf-8")).decode(),
                                  "sha": blob, "branch": branch})
        return self._json("POST", f"{repo}/pulls",
                          {"title": title, "head": branch, "base": base, "body": body})["html_url"]
