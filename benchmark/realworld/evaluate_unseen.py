"""Score tools once on the unseen advisories (see UNSEEN.md for the fixed protocol).

    python -m benchmark.realworld.evaluate_unseen --fetch-only
    python -m benchmark.realworld.evaluate_unseen --tool aiverify-0.6.0=PATH_TO_OLD_CHECKOUT \
        --semgrep PATH_TO_SEMGREP

Every tool sees exactly the same files: the Python files each fix modified, at the
vulnerable and at the fixed revision. Files are parsed, never imported or executed.
The manifest's hash is checked first, so a changed manifest cannot be scored silently.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from benchmark.realworld.evaluate import cache_path, fetch, function_spans, near_change  # noqa: E402
from benchmark.run import BANDIT_MAP, OURS_MAP  # noqa: E402

UNSEEN = os.path.join(HERE, "unseen_manifest.json")
PROTOCOL = os.path.join(HERE, "UNSEEN.md")
CORE = ("code_injection", "command_injection", "deserialization", "hardcoded_secret",
        "path_traversal", "sql_injection")
# Semgrep rules carry CWE metadata, so findings are mapped by CWE, not by rule name.
SEMGREP_CWE = {"77": "command_injection", "78": "command_injection", "89": "sql_injection",
               "915": "sql_injection", "22": "path_traversal", "23": "path_traversal",
               "73": "path_traversal", "502": "deserialization", "94": "code_injection",
               "95": "code_injection", "96": "template_injection", "1336": "template_injection",
               "798": "hardcoded_secret", "259": "hardcoded_secret", "321": "hardcoded_secret",
               "918": "ssrf", "79": "xss", "80": "xss", "601": "open_redirect", "611": "xxe",
               "776": "xxe"}
WORKER = """
import json, sys
from aiverify.analyzer.engine import detect_issues
out = {}
for p in json.load(sys.stdin):
    try:
        res = detect_issues(open(p, encoding="utf-8", errors="replace").read())
        out[p] = None if res is None else [[i["type"], i["line"]] for i in res["issues"]]
    except Exception as e:
        out[p] = []
        print("scan error", type(e).__name__, file=sys.stderr)
print(json.dumps(out))
"""


def norm(p):
    return os.path.normcase(os.path.abspath(p))


def chunks(seq, n):
    return [seq[i:i + n] for i in range(0, len(seq), n)]


def scan_aiverify(root, paths):
    def one(part):
        env = dict(os.environ, PYTHONPATH=root, PYTHONUTF8="1")
        proc = subprocess.run([sys.executable, "-W", "ignore", "-c", WORKER], input=json.dumps(part),
                              capture_output=True, text=True, env=env, cwd=root)
        if proc.returncode:
            raise RuntimeError(proc.stderr[-400:])
        return json.loads(proc.stdout)
    found, unparsed = {}, set()
    with ThreadPoolExecutor(6) as ex:
        for part in ex.map(one, chunks(paths, 60)):
            for p, issues in part.items():
                if issues is None:
                    unparsed.add(norm(p))
                found[norm(p)] = [(OURS_MAP.get(t), ln) for t, ln in issues or [] if OURS_MAP.get(t)]
    return found, unparsed


def scan_bandit(paths):
    def one(part):
        proc = subprocess.run([sys.executable, "-m", "bandit", "-f", "json", "-q", *part],
                              capture_output=True, text=True, encoding="utf-8")
        return json.loads(proc.stdout)["results"]
    found = defaultdict(list)
    with ThreadPoolExecutor(6) as ex:
        for results in ex.map(one, chunks(paths, 40)):
            for r in results:
                if BANDIT_MAP.get(r["test_id"]):
                    found[norm(r["filename"])].append((BANDIT_MAP[r["test_id"]], r["line_number"]))
    return found


def scan_semgrep(exe, paths):
    found, failed = defaultdict(list), set()
    env = dict(os.environ, PYTHONUTF8="1", SEMGREP_SEND_METRICS="off")
    for part in chunks(paths, 150):
        proc = subprocess.run([exe, "scan", "--config", "p/python", "--config", "p/security-audit",
                               "--metrics", "off", "--no-git-ignore", "--timeout", "60", "--jobs", "6",
                               "--max-target-bytes", "0", "--json", "--quiet", *part],
                              capture_output=True, text=True, encoding="utf-8", env=env)
        data = json.loads(proc.stdout[proc.stdout.index("{"):])
        failed |= {e.get("path") for e in data["errors"] if e.get("type") == "Timeout"}
        for r in data["results"]:
            cwes = r["extra"]["metadata"].get("cwe") or []
            cwes = [cwes] if isinstance(cwes, str) else cwes
            for cat in {SEMGREP_CWE.get(m.group(1)) for c in cwes if (m := re.match(r"CWE-(\d+)", c))} - {None}:
                found[norm(r["path"])].append((cat, r["start"]["line"]))
    print(f"semgrep: {len(failed)} of {len(paths)} files hit a rule timeout")
    return found


def wilson(k, n, z=1.96):
    if not n:
        return 0.0, 0.0
    p, d = k / n, 1 + z * z / n
    mid, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (mid - half) / d, (mid + half) / d


def mcnemar(a_only, b_only):
    """Exact two-sided p-value for paired outcomes."""
    n = a_only + b_only
    if not n:
        return 1.0
    tail = sum(math.comb(n, i) for i in range(min(a_only, b_only) + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def score(entries, tools, unparsed):
    rows = []
    for e in entries:
        files = [f for f in e["files"]
                 if all(os.path.exists(cache_path(e["repo"], e[r], f["path"]))
                        for r in ("vulnerable_commit", "fix_commit"))]
        if not files:
            continue
        pairs = [(f, cache_path(e["repo"], e["vulnerable_commit"], f["path"]),
                  cache_path(e["repo"], e["fix_commit"], f["path"])) for f in files]
        if any(norm(v) in unparsed for _, v, _ in pairs):
            continue
        row = {"ghsa": e["ghsa"], "category": e["category"], "repo_in_dev": e["repo_in_dev"], "tools": {}}
        for name, found in tools.items():
            t = {"detected": False, "localized": False, "vuln_n": 0, "fixed_n": 0, "findings": 0}
            for f, v, x in pairs:
                hits = [ln for cat, ln in found.get(norm(v), []) if cat == e["category"]]
                if hits:
                    with open(v, encoding="utf-8", errors="replace") as fh:
                        spans = function_spans(fh.read())
                    t["localized"] |= any(near_change(ln, f["changed_lines"], spans) for ln in hits)
                t["detected"] |= bool(hits)
                t["vuln_n"] += len(hits)
                t["fixed_n"] += sum(cat == e["category"] for cat, _ in found.get(norm(x), []))
                t["findings"] += len(found.get(norm(v), []))
            t["fix_sensitive"] = t["fixed_n"] < t["vuln_n"]
            row["tools"][name] = t
        rows.append(row)
    return rows


def render(rows, tools, meta):
    first, *others = tools
    md = ["# Unseen CVE test", "",
          "Generated by `python -m benchmark.realworld.evaluate_unseen` under the protocol fixed in "
          "`benchmark/realworld/UNSEEN.md` before the detector was changed.", ""]
    md += [f"- {k}: {v}" for k, v in meta.items()] + [""]

    def table(title, sel):
        n = len(sel)
        out = [f"## {title} ({n} advisories)", "",
               "| Tool | Localized (primary) | 95% interval | Detected | Fix-sensitive | Findings per advisory |",
               "|---|---|---|---|---|---|"]
        for t in tools:
            c = {m: sum(r["tools"][t][m] for r in sel) for m in
                 ("localized", "detected", "fix_sensitive", "findings")}
            lo, hi = wilson(c["localized"], n)
            out.append(f"| {t} | {c['localized']} ({100 * c['localized'] / n:.0f}%) | {100 * lo:.0f}–{100 * hi:.0f}% | "
                       f"{c['detected']} ({100 * c['detected'] / n:.0f}%) | {c['fix_sensitive']} "
                       f"({100 * c['fix_sensitive'] / n:.0f}%) | {c['findings'] / n:.1f} |")
        out.append("")
        for t in others:
            a = sum(r["tools"][first]["localized"] and not r["tools"][t]["localized"] for r in sel)
            b = sum(r["tools"][t]["localized"] and not r["tools"][first]["localized"] for r in sel)
            out.append(f"- {first} vs {t}: only {first} {a}, only {t} {b}, exact McNemar p = {mcnemar(a, b):.3f}")
        return out + [""]

    core = [r for r in rows if r["category"] in CORE]
    md += table("Primary: six core classes", core)
    md += table("Core classes, repositories never seen in development", [r for r in core if not r["repo_in_dev"]])
    md += table("All eleven classes", rows)
    for cat in sorted({r["category"] for r in rows}):
        md += table(cat, [r for r in rows if r["category"] == cat])
    return "\n".join(md)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fetch-only", action="store_true")
    ap.add_argument("--tool", action="append", default=[], metavar="NAME=CHECKOUT",
                    help="an extra aiverify version to score, e.g. the one before the changes")
    ap.add_argument("--semgrep", help="path to the semgrep executable")
    ap.add_argument("--out", default=os.path.join(ROOT, "benchmark", "results"))
    args = ap.parse_args(argv)

    with open(UNSEEN, "rb") as f:
        raw = f.read().replace(b"\r\n", b"\n")
    digest = hashlib.sha256(raw).hexdigest()
    with open(PROTOCOL, encoding="utf-8") as f:
        if digest not in f.read():
            raise SystemExit("unseen_manifest.json does not match the hash recorded in UNSEEN.md")
    entries = json.loads(raw)

    jobs = [(e["repo"], e[r], f["path"]) for e in entries for f in e["files"]
            for r in ("vulnerable_commit", "fix_commit")]
    with ThreadPoolExecutor(8) as ex:
        got = sum(t is not None for t in ex.map(lambda j: fetch(*j), jobs))
    print(f"fetched {got}/{len(jobs)} file revisions")
    if args.fetch_only:
        return 0

    t0 = time.perf_counter()
    paths = sorted({cache_path(*j) for j in jobs if os.path.exists(cache_path(*j))})
    tools = {}
    tools["aiverify"], unparsed = scan_aiverify(ROOT, paths)
    for spec in args.tool:
        name, _, root = spec.partition("=")
        tools[name], _ = scan_aiverify(root, paths)
    tools["Bandit"] = scan_bandit(paths)
    if args.semgrep:
        tools["Semgrep"] = scan_semgrep(args.semgrep, paths)
    rows = score(entries, tools, unparsed)
    meta = {"Manifest sha256": f"`{digest}`", "Advisories in manifest": len(entries),
            "Scored": f"{len(rows)} (the rest: file no longer available, or not Python 3)",
            "Run time": f"{time.perf_counter() - t0:.0f}s"}
    md = render(rows, list(tools), meta)
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "UNSEEN.md"), "w", encoding="utf-8") as f:
        f.write(md + "\n")
    with open(os.path.join(args.out, "unseen.json"), "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=1)
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
