"""Scanning a repository and checking a fix. Both run in a child process, so that a huge or odd
repository can be stopped, and cannot take the server down with it."""

from __future__ import annotations

import difflib
import hashlib
import multiprocessing
import os
import threading
from collections import Counter

from aiverify.platform.github import GitHub, GitHubError
from aiverify.platform.store import Store

ROOT = os.path.join(os.sep, "aiverify-repository")  # never touched: files exist in memory only
TIMEOUT = int(os.getenv("AIVERIFY_SCAN_TIMEOUT", "900"))
CONTEXT = 7


class JobFailed(Exception):
    pass


def _child(connection, function, args):
    try:
        connection.send((True, function(*args)))
    except MemoryError:
        connection.send((False, "The repository needs more memory than this server has"))
    except Exception as exc:  # noqa: BLE001 - reported to the parent
        connection.send((False, f"The scanner failed ({type(exc).__name__})"))


def isolated(function, *args, timeout: int = TIMEOUT):
    context = multiprocessing.get_context("spawn")
    ours, theirs = context.Pipe(duplex=False)
    process = context.Process(target=_child, args=(theirs, function, args), daemon=True)
    process.start()
    theirs.close()
    try:
        if not ours.poll(timeout):
            raise JobFailed("The scan took too long and was stopped")
        ok, value = ours.recv()
    except (EOFError, OSError):
        raise JobFailed("The scan process ended unexpectedly, probably out of memory") from None
    finally:
        if process.is_alive():
            process.join(5)
        if process.is_alive():
            process.kill()
            process.join()
        ours.close()
    if not ok:
        raise JobFailed(value)
    return value


def _detect(files: dict[str, str]) -> dict[str, dict]:
    from aiverify.analyzer.engine import detect_project
    out = detect_project({os.path.join(ROOT, *p.split("/")): code for p, code in files.items()}, ROOT)
    return {os.path.relpath(p, ROOT).replace(os.sep, "/"): a for p, a in out.items() if a}


def scan(files: dict[str, str]) -> list[dict]:
    from aiverify.cli import analyze_code
    from aiverify.utils.baseline import fingerprints
    findings = []
    for path, analysis in _detect(files).items():
        if not analysis["issues"]:
            continue
        code = files[path]
        lines = code.splitlines()
        results = analyze_code(code, repair=False, triage=True, analysis=analysis)["issues"]
        for r, (kind, text, n) in zip(results, fingerprints(results, code)):
            issue, line = r["issue"], r["issue"].get("line") or 0
            first = max(1, line - CONTEXT)
            findings.append({
                "path": path, "line": line, "type": issue["type"], "severity": r["severity"].upper(),
                "score": r["exploitability"]["score"], "message": issue["message"], "cwe": issue.get("cwe"),
                "fingerprint": hashlib.sha256(f"{path}\0{kind}\0{text}\0{n}".encode("utf-8", "replace")).hexdigest(),
                "detail": {"snippet": {"start": first, "lines": [s[:400] for s in lines[first - 1:line + CONTEXT]]},
                           "hint": r["fix"], "sources": issue.get("sources") or [], "sink": issue.get("sink"),
                           "exploitability": r["exploitability"], "explanation": r["explanation"]}})
    return findings


def fix(files: dict[str, str], path: str, kind: str, line: int) -> dict:
    """Fix one finding with the deterministic rules, then scan the whole project again with the fix."""
    from aiverify.repair.repair_loop import RepairAgent
    before = _detect(files)
    issue = next((i for i in before.get(path, {"issues": []})["issues"]
                  if i["type"] == kind and (i.get("line") or 0) == line), None)
    if issue is None:
        return {"status": "REJECTED", "reason": "The finding is no longer reported by this version of the scanner"}
    original = files[path]
    fixed = RepairAgent(use_ai=False)._rule_patch(original, [issue]).code
    if fixed.strip() == original.strip():
        return {"status": "NO_RULE", "reason": "There is no automatic fix for this code"}
    diff = "".join(difflib.unified_diff(original.splitlines(True), fixed.splitlines(True), f"a/{path}", f"b/{path}"))
    out = {"diff": diff, "code": fixed}

    def count(result):
        return Counter((p, i["type"]) for p, a in result.items() for i in a["issues"])
    after, was = _detect({**files, path: fixed}), count(before)
    if path not in after:
        return {**out, "status": "REJECTED", "reason": "The fix does not parse"}
    now = count(after)
    added = [f"{t} in {p}" for (p, t), n in now.items() if n > was[p, t]]
    if now[path, kind] >= was[path, kind]:
        return {**out, "status": "REJECTED", "reason": "The scanner still reports the problem after the fix"}
    if added:
        return {**out, "status": "REJECTED", "reason": "The fix causes a new finding: " + ", ".join(added[:3])}
    return {**out, "status": "CHECKED", "caution": caution(diff)}


CAUTIONS = {
    "json.load": "The data format changes from Python objects to JSON. Whatever writes this data has to write JSON too, "
                 "and custom classes do not survive.",
    "safe_load(": "YAML tags that create Python objects are refused now.",
    "literal_eval(": "Only plain values such as numbers, strings and lists are accepted now, not expressions.",
    "os.environ": "Set the environment variable before deploying, and replace the old secret: it stays in the git history.",
    "subprocess.": "The input can no longer start other commands, but it still chooses an argument of this one, for "
                   "example which file it works on. Check that every value is acceptable.",
    "_safe_path(": "Paths outside the base folder now raise ValueError.",
}


def caution(diff: str) -> str | None:
    """What a correct fix may still break, for the person who merges it."""
    added = "\n".join(line for line in diff.splitlines() if line.startswith("+"))
    return next((text for mark, text in CAUTIONS.items() if mark in added), None)


class Worker:
    """One scan at a time, in the order they were asked for."""

    def __init__(self, store: Store, github: GitHub):
        self.store, self.github = store, github
        self._wake, self._stop = threading.Event(), threading.Event()
        self._thread: threading.Thread | None = None

    def start(self):
        self.store.fail_interrupted()
        self._thread = threading.Thread(target=self._loop, name="aiverify-scans", daemon=True)
        self._thread.start()
        self.wake()

    def stop(self):
        self._stop.set()
        self._wake.set()

    def wake(self):
        self._wake.set()

    def _loop(self):
        while not self._stop.is_set():
            run = self.store.next_queued()
            if run:
                self.work(run)
            else:
                self._wake.wait(30)
                self._wake.clear()

    def work(self, run: dict):
        project = self.store.project(run["project_id"])
        try:
            if project is None:
                return
            owner, name = project["owner"], project["name"]
            self.store.step(run["id"], "Finding the latest commit")
            branch, sha = self.github.latest(owner, name)
            self.store.step(run["id"], "Downloading the code", branch=branch, sha=sha)
            files = self.github.python_files(owner, name, sha, wanted)
            if not files:
                raise GitHubError("There is no Python code to scan in this repository")
            self.store.step(run["id"], "Scanning", files=len(files), lines=sum(c.count("\n") for c in files.values()))
            self.store.finish(run["id"], isolated(scan, files), files)
        except (GitHubError, JobFailed) as exc:
            self.store.fail(run["id"], str(exc))
        except Exception as exc:  # noqa: BLE001 - one bad scan must not end the worker
            self.store.fail(run["id"], f"Unexpected error ({type(exc).__name__})")


def wanted(path: str) -> bool:
    from aiverify.cli import DEFAULT_EXCLUDES, _excluded
    return not _excluded(path, [*DEFAULT_EXCLUDES, "test", "tests", "test_*.py", "*_test.py", "conftest.py"])
