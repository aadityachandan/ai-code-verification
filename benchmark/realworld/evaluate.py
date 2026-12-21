"""Evaluate detectors on real-world CVE fix commits (see collect.py).

For each advisory, the Python files modified by its fix commit are fetched at the
vulnerable (parent) and fixed revisions into benchmark/realworld/.cache/ (git-ignored).
Files are only parsed, never imported or executed.

Per advisory and tool:
  detected      a finding of the advisory's class in any modified file (vulnerable rev)
  localized     ... inside a function the fix changed (or within 5 lines at module level)
  fix-sensitive the fixed revision has fewer findings of that class in those files

    python -m benchmark.realworld.evaluate [--no-bandit] [--out DIR]
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import subprocess
import sys
import time
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from aiverify.analyzer.engine import detect_issues  # noqa: E402
from benchmark.run import BANDIT_MAP, OURS_MAP  # noqa: E402

CACHE = os.path.join(HERE, ".cache")
MANIFEST = os.path.join(HERE, "manifest.json")
WINDOW = 5


# ------------------------------------------------------------------ fetch --

def cache_path(repo: str, sha: str, path: str) -> str:
    return os.path.join(CACHE, repo.replace("/", "__"), sha[:12], *path.split("/"))


def fetch(repo: str, sha: str, path: str) -> str | None:
    dest = cache_path(repo, sha, path)
    if os.path.exists(dest):
        with open(dest, encoding="utf-8", errors="replace") as f:
            return f.read()
    out = subprocess.run(["gh", "api", "-H", "Accept: application/vnd.github.raw",
                          f"/repos/{repo}/contents/{path}?ref={sha}"],
                         capture_output=True)
    if out.returncode != 0:
        return None
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    text = out.stdout.decode("utf-8", errors="replace")
    with open(dest, "w", encoding="utf-8") as f:
        f.write(text)
    return text


# ---------------------------------------------------------------- helpers --

def function_spans(code: str) -> list[tuple[int, int]]:
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return []
    return [(n.lineno, getattr(n, "end_lineno", n.lineno)) for n in ast.walk(tree)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def near_change(line: int, changed: list[int], spans) -> bool:
    for c in changed:
        if abs(line - c) <= WINDOW:
            return True
        inner = [s for s in spans if s[0] <= c <= s[1]]
        if inner:
            start, end = min(inner, key=lambda s: s[1] - s[0])
            if start <= line <= end:
                return True
    return False


def ours(code: str, mode: str) -> list[tuple[str, int]] | None:
    res = detect_issues(code)
    if res is None:
        return None
    out = []
    for i in res["issues"]:
        cat = OURS_MAP.get(i["type"])
        if cat and (mode == "all" or i.get("severity") in ("CRITICAL", "HIGH")):
            if mode == "confirmed" and i.get("severity") != "CRITICAL" and cat != "hardcoded_secret":
                continue
            out.append((cat, i["line"]))
    return out


def bandit(paths: list[str]) -> dict[str, list[tuple[str, int]]]:
    if not paths:
        return {}
    proc = subprocess.run([sys.executable, "-m", "bandit", "-f", "json", "-q", *paths],
                          capture_output=True, text=True)
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {}
    out = defaultdict(list)
    for r in data.get("results", []):
        cat = BANDIT_MAP.get(r["test_id"])
        if cat:
            out[os.path.normcase(os.path.abspath(r["filename"]))].append((cat, r["line_number"]))
    return out


# ------------------------------------------------------------------- main --

TOOLS = ("This project (all)", "This project (confirmed taint)", "Bandit")


def evaluate(entries, use_bandit=True):
    rows = []
    for e in entries:
        files = []
        for f in e["files"]:
            vuln = fetch(e["repo"], e["vulnerable_commit"], f["path"])
            fixed = fetch(e["repo"], e["fix_commit"], f["path"])
            if vuln is not None and fixed is not None:
                files.append((f, vuln, fixed))
        if not files:
            continue
        row = {"ghsa": e["ghsa"], "cve": e["cve"], "repo": e["repo"], "category": e["category"],
               "package": e["package"], "parsed": True, "tools": {}}
        per_tool = {t: {"detected": False, "localized": False, "vuln_n": 0, "fixed_n": 0}
                    for t in TOOLS}
        b_vuln = b_fixed = {}
        if use_bandit:
            b_vuln = bandit([cache_path(e["repo"], e["vulnerable_commit"], f["path"]) for f, _, _ in files])
            b_fixed = bandit([cache_path(e["repo"], e["fix_commit"], f["path"]) for f, _, _ in files])
        for f, vuln, fixed in files:
            spans = function_spans(vuln)
            results = {
                TOOLS[0]: (ours(vuln, "all"), ours(fixed, "all")),
                TOOLS[1]: (ours(vuln, "confirmed"), ours(fixed, "confirmed")),
            }
            if results[TOOLS[0]][0] is None:
                row["parsed"] = False  # e.g. Python 2 source
            if use_bandit:
                kv = os.path.normcase(os.path.abspath(cache_path(e["repo"], e["vulnerable_commit"], f["path"])))
                kf = os.path.normcase(os.path.abspath(cache_path(e["repo"], e["fix_commit"], f["path"])))
                results[TOOLS[2]] = (b_vuln.get(kv, []), b_fixed.get(kf, []))
            for tool, (v, x) in results.items():
                v = [ln for cat, ln in (v or []) if cat == e["category"]]
                x = [ln for cat, ln in (x or []) if cat == e["category"]]
                t = per_tool[tool]
                t["detected"] |= bool(v)
                t["localized"] |= any(near_change(ln, f["changed_lines"], spans) for ln in v)
                t["vuln_n"] += len(v)
                t["fixed_n"] += len(x)
        for tool, t in per_tool.items():
            if tool == TOOLS[2] and not use_bandit:
                continue
            t["fix_sensitive"] = t["fixed_n"] < t["vuln_n"]
            row["tools"][tool] = t
        rows.append(row)
    return rows


def summarize(rows):
    cats = sorted({r["category"] for r in rows})
    table = {}
    for scope in ["all", *cats]:
        sel = [r for r in rows if r["parsed"] and (scope == "all" or r["category"] == scope)]
        table[scope] = {"advisories": len(sel)}
        for tool in TOOLS:
            have = [r["tools"][tool] for r in sel if tool in r["tools"]]
            if have:
                table[scope][tool] = {k: sum(t[k] for t in have) for k in
                                      ("detected", "localized", "fix_sensitive")}
    return table


def pct(a, b):
    return f"{a}/{b} ({100 * a / b:.0f}%)" if b else "0/0"


def render(rows, table, seconds) -> str:
    skipped = sum(not r["parsed"] for r in rows)
    md = ["# Real-world evaluation: GitHub-reviewed Python CVEs", "",
          "Generated by `python -m benchmark.realworld.evaluate` from `manifest.json` "
          "(built by `collect.py` from the GitHub Advisory Database). Each advisory's fix "
          "commit is analysed at the vulnerable parent and at the fix; only the Python files "
          "the fix modified are scanned, file by file.", "",
          f"{len(rows)} advisories fetched; {skipped} skipped because a file does not parse "
          f"as Python 3. Run time {seconds:.0f}s.", "",
          "- **Detected**: a finding of the advisory's class anywhere in the modified files.",
          f"- **Localized**: such a finding inside a function the fix changed (or within {WINDOW} lines).",
          "- **Fix-sensitive**: the fixed revision has fewer findings of that class.", ""]
    for scope, data in table.items():
        n = data["advisories"]
        if not n:
            continue
        md += [f"## {'All classes' if scope == 'all' else scope} ({n} advisories)", "",
               "| Tool | Detected | Localized | Fix-sensitive |", "|---|---|---|---|"]
        for tool in TOOLS:
            if tool in data:
                d = data[tool]
                md.append(f"| {tool} | {pct(d['detected'], n)} | {pct(d['localized'], n)} | "
                          f"{pct(d['fix_sensitive'], n)} |")
        md.append("")
    md += ["## Per advisory", "", "| Advisory | Package | Class | Ours (all) | Ours (confirmed) | Bandit |",
           "|---|---|---|---|---|---|"]
    mark = lambda t: "—" if t is None else ("✔ localized" if t["localized"] else
                                             "✔" if t["detected"] else "✘")
    for r in rows:
        if not r["parsed"]:
            continue
        md.append(f"| [{r['cve'] or r['ghsa']}](https://github.com/advisories/{r['ghsa']}) | "
                  f"{r['package']} | {r['category']} | {mark(r['tools'].get(TOOLS[0]))} | "
                  f"{mark(r['tools'].get(TOOLS[1]))} | {mark(r['tools'].get(TOOLS[2]))} |")
    md += ["", "## Limitations", "",
           "- Only files modified by the fix are scanned, one file at a time, so flows that start "
           "in another module are invisible to every tool here.",
           "- 'Localized' uses the fix's changed lines as ground truth for where the bug is; a fix "
           "can legitimately change a different place (for example adding a validator upstream).",
           "- Some advisory classes (e.g. path traversal in archive extraction, template injection) "
           "use sinks no tool here models.", ""]
    return "\n".join(md)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--no-bandit", action="store_true")
    ap.add_argument("--out", default=os.path.join(ROOT, "benchmark", "results"))
    args = ap.parse_args(argv)
    with open(MANIFEST, encoding="utf-8") as f:
        entries = json.load(f)
    t0 = time.perf_counter()
    rows = evaluate(entries, use_bandit=not args.no_bandit)
    table = summarize(rows)
    md = render(rows, table, time.perf_counter() - t0)
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "REALWORLD.md"), "w", encoding="utf-8") as f:
        f.write(md)
    with open(os.path.join(args.out, "realworld.json"), "w", encoding="utf-8") as f:
        json.dump({"summary": table, "advisories": rows}, f, indent=1)
    print(md.split("## Per advisory")[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
