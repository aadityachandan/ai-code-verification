"""Build benchmark/realworld/manifest.json from the GitHub Advisory Database.

For every reviewed pip advisory in a CWE class we detect, take each fix commit
linked from the advisory, and record the Python files it modified together with
the lines it removed or changed in the *vulnerable* (parent) version. Only
metadata is stored; third-party source is fetched at evaluation time.

    python -m benchmark.realworld.collect [--per-cwe 40]

Requires the GitHub CLI (`gh`) to be authenticated.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MANIFEST = os.path.join(HERE, "manifest.json")

CWE_CATEGORY = {
    "78": "command_injection", "77": "command_injection",
    "89": "sql_injection",
    "22": "path_traversal",
    "502": "deserialization",
    "94": "code_injection", "95": "code_injection",
    "798": "hardcoded_secret",
}
COMMIT_RE = re.compile(r"^https://github\.com/([\w.-]+)/([\w.-]+)/commit/([0-9a-f]{7,40})")
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
SKIP_PATH = re.compile(r"(^|/)(tests?|testing|docs?|examples?)/|(^|/)test_[^/]*\.py$|_test\.py$")
MAX_FILES = 8


def gh(path: str):
    out = subprocess.run(["gh", "api", path], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip()[:200])
    return json.loads(out.stdout)


def gh_pages(path: str):
    out = subprocess.run(["gh", "api", path, "--paginate", "--slurp"],
                         capture_output=True, text=True, encoding="utf-8", errors="replace")
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip()[:200])
    return [item for page in json.loads(out.stdout) for item in page]


def changed_old_lines(patch: str) -> list[int]:
    """Line numbers in the OLD file that the fix removed or replaced. For pure
    insertions, the old line the insertion follows (where a guard was missing)."""
    lines, old = set(), 0
    pending_insert = False
    for row in patch.splitlines():
        m = HUNK_RE.match(row)
        if m:
            old = int(m.group(1))
            continue
        if row.startswith("-"):
            lines.add(old)
            old += 1
        elif row.startswith("+"):
            pending_insert = True
            lines.add(max(1, old - 1))
        else:
            old += 1
    return sorted(lines) if (lines or pending_insert) else []


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--per-cwe", type=int, default=40, help="max fix commits per CWE id")
    args = ap.parse_args(argv)

    entries, seen = [], set()
    for cwe, category in CWE_CATEGORY.items():
        try:
            advisories = gh_pages(f"/advisories?ecosystem=pip&cwes={cwe}&type=reviewed&per_page=100")
        except RuntimeError as exc:
            print(f"CWE-{cwe}: {exc}", file=sys.stderr)
            continue
        taken = 0
        for adv in advisories:
            if taken >= args.per_cwe:
                break
            for ref in adv.get("references") or []:
                m = COMMIT_RE.match(ref if isinstance(ref, str) else ref.get("url", ""))
                if not m or taken >= args.per_cwe:
                    continue
                owner, repo, sha = m.groups()
                key = (owner.lower(), repo.lower(), sha[:12])
                if key in seen:
                    continue
                seen.add(key)
                try:
                    commit = gh(f"/repos/{owner}/{repo}/commits/{sha}")
                except RuntimeError:
                    continue
                if not commit.get("parents"):
                    continue
                files = [f for f in commit.get("files", [])
                         if f["filename"].endswith(".py") and f["status"] == "modified"
                         and f.get("patch") and not SKIP_PATH.search(f["filename"])]
                if not files or len(files) > MAX_FILES:
                    continue
                entries.append({
                    "ghsa": adv["ghsa_id"], "cve": adv.get("cve_id"),
                    "summary": adv.get("summary", "")[:160],
                    "package": ((adv.get("vulnerabilities") or [{}])[0].get("package") or {}).get("name"),
                    "cwe": f"CWE-{cwe}", "category": category,
                    "repo": f"{owner}/{repo}", "fix_commit": commit["sha"],
                    "vulnerable_commit": commit["parents"][0]["sha"],
                    "files": [{"path": f["filename"], "changed_lines": changed_old_lines(f["patch"])}
                              for f in files],
                })
                taken += 1
        print(f"CWE-{cwe} ({category}): {taken} fix commits from {len(advisories)} advisories")

    entries.sort(key=lambda e: (e["category"], e["ghsa"], e["fix_commit"]))
    with open(MANIFEST, "w", encoding="utf-8") as f:
        json.dump(entries, f, indent=1)
    print(f"wrote {len(entries)} entries to {MANIFEST}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
