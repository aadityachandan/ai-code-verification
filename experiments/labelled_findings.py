"""Findings with a label, taken from real security fixes.

For every development CVE (benchmark/realworld/manifest.json) the files are scanned before the fix.
A finding is REAL when it has the class of the CVE, lies in a function the fix changed, and the fix
made it, or one like it in that function, disappear. Every other finding in those files is
OTHER: mostly harmless, but nobody has checked each one.

    from experiments.labelled_findings import load       # cached in benchmark/realworld/.cache
"""

from __future__ import annotations

import json
import os
from collections import Counter
from concurrent.futures import ProcessPoolExecutor

from benchmark.realworld.evaluate import CACHE, MANIFEST, cache_path, function_spans, near_change
from benchmark.run import OURS_MAP

STORE = os.path.join(CACHE, "labelled_findings.json")


def _read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def _names(code: str) -> list[tuple[str, int, int]]:
    import ast
    return [(n.name, n.lineno, n.end_lineno) for n in ast.walk(ast.parse(code)) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def _where(names, line):
    inside = [(b - a, name) for name, a, b in names if a <= line <= b]
    return min(inside)[1] if inside else ""


def advisory(entry) -> list[dict]:
    from aiverify.analyzer.engine import detect_issues
    from aiverify.triage.exploitability import CodeContext, score_issue
    out = []
    for f in entry["files"]:
        before, after = (cache_path(entry["repo"], entry[k], f["path"]) for k in ("vulnerable_commit", "fix_commit"))
        if not os.path.exists(before) or not os.path.exists(after):
            continue
        code, fixed = _read(before), _read(after)
        old, new = detect_issues(code), detect_issues(fixed)
        if old is None or new is None:
            continue
        spans, names, new_names, ctx = function_spans(code), _names(code), _names(fixed), CodeContext(code)
        was = Counter((i["type"], _where(names, i["line"])) for i in old["issues"])
        now = Counter((i["type"], _where(new_names, i["line"])) for i in new["issues"])
        for i in old["issues"]:
            category = OURS_MAP.get(i["type"])
            if category is None:
                continue
            place = i["type"], _where(names, i["line"])
            near = category == entry["category"] and near_change(i["line"], f["changed_lines"], spans)
            out.append({"ghsa": entry["ghsa"], "repo": entry["repo"], "commit": entry["vulnerable_commit"], "path": f["path"], "issue": i,
                        "category": category, "near": near, "real": near and now[place] < was[place],
                        "exploitability": score_issue(i, ctx, old["flow_edges"]).to_dict()})
    return out


def load(rebuild: bool = False) -> list[dict]:
    if rebuild or not os.path.exists(STORE):
        with open(MANIFEST, encoding="utf-8") as f:
            entries = json.load(f)
        with ProcessPoolExecutor(4) as pool:
            rows = [r for part in pool.map(advisory, entries, chunksize=4) for r in part]
        with open(STORE, "w", encoding="utf-8") as f:
            json.dump(rows, f)
    with open(STORE, encoding="utf-8") as f:
        return json.load(f)


if __name__ == "__main__":
    rows = load(rebuild=True)
    print(len(rows), "findings in", len({r["ghsa"] for r in rows}), "advisories and", len({r["repo"] for r in rows}), "repositories;",
          sum(r["real"] for r in rows), "real,", sum(r["near"] for r in rows), "near the fix")
    print(Counter((r["issue"]["severity"], r["real"]) for r in rows))
