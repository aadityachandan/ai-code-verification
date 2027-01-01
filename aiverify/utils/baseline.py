"""Report only findings that are new relative to a git revision (for pull requests).

A finding is identified by its type and the normalised text of its line, plus an
occurrence counter, so it survives line-number shifts from unrelated edits.
"""

from __future__ import annotations

import os
import subprocess
from collections import Counter

from aiverify.analyzer.engine import detect_issues


def _git_show(ref: str, path: str) -> str | None:
    rel = os.path.relpath(path).replace(os.sep, "/")
    try:
        out = subprocess.run(["git", "show", f"{ref}:{rel}"], capture_output=True, check=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None  # file did not exist at the baseline (or not a git repo)
    return out.stdout.decode("utf-8", errors="replace")


def _raw(i):
    """Accept raw detector issues and CLI result rows ({"issue": {...}, ...})."""
    return i["issue"] if "issue" in i else i


def fingerprints(issues, code: str) -> list[tuple]:
    lines = code.splitlines()
    seen = Counter()
    out = []
    for i in map(_raw, issues):
        n = i.get("line") or 0
        text = " ".join(lines[n - 1].split()) if 0 < n <= len(lines) else ""
        key = (i["type"], text)
        out.append((*key, seen[key]))
        seen[key] += 1
    return out


def baseline_fingerprints(ref: str, path: str) -> set:
    old = _git_show(ref, path)
    if old is None:
        return set()
    analysis = detect_issues(old)
    return set(fingerprints(analysis["issues"], old)) if analysis else set()


def keep_new(results, ref: str):
    """Drop, in place, findings that already existed at `ref`. Returns how many were dropped."""
    dropped = 0
    for path, data in results:
        issues = data.get("issues")
        if not issues:
            continue
        with open(path, encoding="utf-8", errors="replace") as f:
            code = f.read()
        old = baseline_fingerprints(ref, path)
        fps = fingerprints(issues, code)
        kept = [i for i, fp in zip(issues, fps) if fp not in old]
        dropped += len(issues) - len(kept)
        data["issues"] = kept
        data["baseline_dropped"] = len(issues) - len(kept)
    return dropped


def markdown_summary(results, root: str, title="aiverify security scan") -> str:
    """Pull-request comment: findings table plus verified patches as diffs."""
    rows, patches = [], []
    for path, data in results:
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        for row in data.get("issues", []):
            i = _raw(row)
            ex = row.get("exploitability") or {}
            score = f"{ex['score']:.1f}" if "score" in ex else ""
            exploit = (row.get("exploit") or {}).get("status", "")
            msg = str(i.get("message", "")).replace("|", "\\|")
            rows.append(f"| {row.get('severity', i.get('severity'))} | `{rel}:{i.get('line')}` | "
                        f"{i['type']} ({i.get('cwe') or ''}) | {score} | {exploit} | {msg} |")
        rep = data.get("repair") or {}
        results = [f["status"] for f in rep.get("findings") or []]
        # Also when some findings have no fix: then the patch holds only fixes that passed every check.
        if rep.get("diff") and (rep.get("status") == "VERIFIED" or "VERIFIED" in results and "PARTIAL" not in results):
            some = f" ({results.count('VERIFIED')} of {len(results)} findings)" if "OPEN" in results else ""
            patches.append(f"<details><summary>Verified fix for <code>{rel}</code>{some}</summary>\n\n"
                           f"```diff\n{rep['diff']}\n```\n</details>")
    if not rows:
        return f"### {title}\n\nNo new findings. ✅\n"
    md = [f"### {title}", "", f"**{len(rows)} new finding(s)**", "",
          "| Severity | Location | Type | Exploitability | Exploit | Message |",
          "|---|---|---|---|---|---|", *rows]
    if patches:
        md += ["", "#### Patches that passed every verification stage", "", *patches]
    return "\n".join(md) + "\n"
