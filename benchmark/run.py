"""Benchmark this project's detector against Bandit on a labelled corpus.

Methodology (OWASP-Benchmark style, one verdict per test case):
  * Every file in benchmark/cases/<category>/ starts with a ground-truth label:
        # benchmark: category=<cat> vulnerable=<yes|no> source=<input|argv|flask|none>
  * A tool "flags" a case if it reports at least one finding that maps to the
    case's category. That gives TP / FP / FN / TN for each case.
  * Findings that map to a *different* category are counted separately as
    off-category noise and do not affect precision or recall.
  * Two operating points per tool:
        all   - every finding
        high  - ours: confidence >= 70 (taint-confirmed sinks + secrets)
                Bandit: severity >= MEDIUM and confidence >= MEDIUM (-ll -ii)

Usage:  python -m benchmark.run [--cases DIR] [--out DIR]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from aiverify.analyzer.engine import detect_issues  # noqa: E402

CATEGORIES = {
    "code_injection": "CWE-95",
    "command_injection": "CWE-78",
    "sql_injection": "CWE-89",
    "path_traversal": "CWE-22",
    "deserialization": "CWE-502",
    "hardcoded_secret": "CWE-798",
    "ssrf": "CWE-918",
    "template_injection": "CWE-1336",
    "xss": "CWE-79",
    "open_redirect": "CWE-601",
    "xxe": "CWE-611",
}

OURS_MAP = {
    "EvalTainted": "code_injection", "EvalUsage": "code_injection",
    "ExecTainted": "code_injection", "ExecUsage": "code_injection",
    "CommandInjection": "command_injection", "OSCommand": "command_injection",
    "SQLInjection": "sql_injection", "SQLInjectionRisk": "sql_injection",
    "PathTraversal": "path_traversal", "PathTraversalRisk": "path_traversal",
    "TarSlip": "path_traversal",
    "UnsafeDeserialization": "deserialization", "UnsafeDeserializationRisk": "deserialization",
    "ArgumentInjection": "command_injection",
    "HardcodedSecret": "hardcoded_secret", "MongoURI": "hardcoded_secret",
    "SSRF": "ssrf", "SSRFRisk": "ssrf",
    "TemplateInjection": "template_injection", "TemplateInjectionRisk": "template_injection",
    "XSS": "xss", "XSSRisk": "xss",
    "OpenRedirect": "open_redirect",
    "XXE": "xxe", "XXERisk": "xxe",
}

BANDIT_MAP = {
    "B307": "code_injection", "B102": "code_injection",
    "B404": "command_injection", "B602": "command_injection", "B603": "command_injection",
    "B604": "command_injection", "B605": "command_injection", "B606": "command_injection",
    "B607": "command_injection", "B609": "command_injection",
    "B608": "sql_injection", "B610": "sql_injection", "B611": "sql_injection",
    "B202": "path_traversal",
    "B301": "deserialization", "B302": "deserialization", "B403": "deserialization",
    "B506": "deserialization",
    "B105": "hardcoded_secret", "B106": "hardcoded_secret", "B107": "hardcoded_secret",
    "B310": "ssrf",
    "B701": "xss", "B703": "xss", "B308": "xss", "B704": "xss",
    "B702": "template_injection",
    "B320": "xxe", "B313": "xxe", "B314": "xxe", "B315": "xxe", "B316": "xxe", "B317": "xxe",
    "B318": "xxe", "B319": "xxe", "B410": "xxe",
}

_LEVEL = {"UNDEFINED": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}
HEADER_RE = re.compile(
    r"#\s*benchmark:\s*category=(\w+)\s+vulnerable=(yes|no)\s+source=(\w+)"
    r"(?:\s+split=(dev|holdout))?")
SPLITS = {
    "holdout": "Held-out set (written after the detector rules; never used to tune them)",
    "dev": "Development set (detector rules were designed with these cases visible)",
    "all": "Full corpus",
}


@dataclass
class Case:
    path: str
    rel: str
    category: str
    vulnerable: bool
    source: str
    split: str = "dev"


@dataclass
class Finding:
    category: str | None
    rule: str
    line: int
    high: bool


@dataclass
class ToolRun:
    name: str
    findings: dict[str, list[Finding]] = field(default_factory=dict)
    seconds: float = 0.0
    version: str = ""


# ------------------------------------------------------------------ cases --


def load_cases(cases_dir: str) -> list[Case]:
    cases = []
    for root, _, files in os.walk(cases_dir):
        for f in sorted(files):
            if not f.endswith(".py"):
                continue
            path = os.path.join(root, f)
            with open(path, encoding="utf-8") as fh:
                m = HEADER_RE.match(fh.readline())
            if not m:
                raise ValueError(f"{path}: missing '# benchmark:' label on line 1")
            cat, vuln, src, split = m.groups()
            if cat not in CATEGORIES:
                raise ValueError(f"{path}: unknown category {cat}")
            rel = os.path.relpath(path, cases_dir).replace(os.sep, "/")
            cases.append(Case(os.path.abspath(path), rel, cat, vuln == "yes", src, split or "dev"))
    return sorted(cases, key=lambda c: c.rel)


# ------------------------------------------------------------------ tools --


def run_ours(cases: list[Case]) -> ToolRun:
    run = ToolRun("This project")
    t0 = time.perf_counter()
    for c in cases:
        with open(c.path, encoding="utf-8") as fh:
            result = detect_issues(fh.read())
        issues = result["issues"] if result else []
        run.findings[c.rel] = [
            Finding(OURS_MAP.get(i["type"]), i["type"], i.get("line", 0),
                    i.get("confidence", 0) >= 70)
            for i in issues
        ]
    run.seconds = time.perf_counter() - t0
    return run


def run_bandit(cases: list[Case], cases_dir: str) -> ToolRun:
    run = ToolRun("Bandit")
    try:
        ver = subprocess.run([sys.executable, "-m", "bandit", "--version"],
                             capture_output=True, text=True)
        run.version = ver.stdout.splitlines()[0].split()[-1] if ver.stdout else ""
    except (OSError, IndexError):
        pass
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-m", "bandit", "-r", cases_dir, "-f", "json", "-q"],
        capture_output=True, text=True,
    )
    run.seconds = time.perf_counter() - t0
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as e:
        raise RuntimeError(f"Bandit did not return JSON (is it installed?): {proc.stderr[-300:]}") from e

    by_path = {os.path.normcase(os.path.abspath(c.path)): c.rel for c in cases}
    run.findings = {c.rel: [] for c in cases}
    for r in data.get("results", []):
        rel = by_path.get(os.path.normcase(os.path.abspath(r["filename"])))
        if rel is None:
            continue
        high = (_LEVEL[r["issue_severity"]] >= 2 and _LEVEL[r["issue_confidence"]] >= 2)
        run.findings[rel].append(
            Finding(BANDIT_MAP.get(r["test_id"]), r["test_id"], r["line_number"], high))
    return run


def combine(name: str, a: ToolRun, b: ToolRun) -> ToolRun:
    """Union of two tools' findings: what you get running both in CI."""
    run = ToolRun(name, seconds=a.seconds + b.seconds)
    for rel in a.findings.keys() | b.findings.keys():
        run.findings[rel] = a.findings.get(rel, []) + b.findings.get(rel, [])
    return run


# ---------------------------------------------------------------- scoring --


def _ratio(a, b):
    return a / b if b else 0.0


def metrics(tp, fp, fn, tn) -> dict:
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    fpr = _ratio(fp, fp + tn)
    f1 = _ratio(2 * precision * recall, precision + recall)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(precision, 3), "recall": round(recall, 3),
            "f1": round(f1, 3), "fpr": round(fpr, 3),
            "youden": round(recall - fpr, 3)}


def score(cases: list[Case], run: ToolRun, mode: str) -> dict:
    per_cat = defaultdict(lambda: [0, 0, 0, 0])
    per_source = defaultdict(lambda: [0, 0])  # [detected, total] over vulnerable cases
    verdicts = {}
    noise = 0
    for c in cases:
        fs = [f for f in run.findings.get(c.rel, []) if mode == "all" or f.high]
        flagged = any(f.category == c.category for f in fs)
        noise += sum(1 for f in fs if f.category and f.category != c.category)
        verdicts[c.rel] = flagged
        idx = (0 if flagged else 2) if c.vulnerable else (1 if flagged else 3)
        per_cat[c.category][idx] += 1
        if c.vulnerable:
            per_source[c.source][1] += 1
            per_source[c.source][0] += int(flagged)

    total = [sum(v[i] for v in per_cat.values()) for i in range(4)]
    return {
        "overall": metrics(*total),
        "categories": {k: metrics(*per_cat[k]) for k in CATEGORIES if k in per_cat},
        "recall_by_source": {k: {"detected": v[0], "total": v[1],
                                 "recall": round(_ratio(*v), 3)}
                             for k, v in sorted(per_source.items())},
        "off_category_findings": noise,
        "verdicts": verdicts,
    }


# ----------------------------------------------------------------- report --


def pct(x):
    return f"{x * 100:.1f}%"


def split_cases(cases, split):
    return cases if split == "all" else [c for c in cases if c.split == split]


def render_markdown(cases, runs, all_scores) -> str:
    scores = all_scores["all"]
    n_v = sum(c.vulnerable for c in cases)
    lines = [
        "# Benchmark: This project vs Bandit",
        "",
        f"Corpus: **{len(cases)} labelled cases** ({n_v} vulnerable, {len(cases) - n_v} safe "
        f"look-alikes) across {len(CATEGORIES)} CWE classes. A case counts as flagged when the "
        "tool reports a finding of that case's class. *Combined* is the union of both tools "
        "(what you get running both in CI). Generated by `python -m benchmark.run`.",
        "",
    ]
    for split, title in SPLITS.items():
        sub = split_cases(cases, split)
        if not sub or (split != "all" and len(sub) == len(cases)):
            continue
        sv = sum(c.vulnerable for c in sub)
        lines += [f"## {title}", "", f"{len(sub)} cases ({sv} vulnerable, {len(sub) - sv} safe).", "",
                  "| Tool | Mode | Precision | Recall | F1 | FP rate | Youden (TPR−FPR) | TP | FP | FN | TN | Off-class noise |",
                  "|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for run in runs:
            for mode in ("all", "high"):
                s = all_scores[split][run.name][mode]
                m = s["overall"]
                label = "all findings" if mode == "all" else "high confidence"
                lines.append(
                    f"| {run.name} | {label} | {pct(m['precision'])} | {pct(m['recall'])} | "
                    f"**{pct(m['f1'])}** | {pct(m['fpr'])} | {m['youden']:+.3f} | {m['tp']} | "
                    f"{m['fp']} | {m['fn']} | {m['tn']} | {s['off_category_findings']} |")
        lines.append("")

    lines += ["## F1 by vulnerability class (full corpus, all findings)", "",
              "| Class | CWE | " + " | ".join(r.name for r in runs) + " |",
              "|---|---|" + "---|" * len(runs)]
    for cat, cwe in CATEGORIES.items():
        row = [scores[r.name]["all"]["categories"].get(cat) for r in runs]
        cells = [f"{pct(m['f1'])} (P {pct(m['precision'])} / R {pct(m['recall'])})" if m else "–"
                 for m in row]
        lines.append(f"| {cat} | {cwe} | " + " | ".join(cells) + " |")

    lines += ["", "## Recall by taint source (full corpus, all findings)", "",
              "| Source | " + " | ".join(r.name for r in runs) + " |",
              "|---|" + "---|" * len(runs)]
    sources = sorted({c.source for c in cases if c.vulnerable})
    for src in sources:
        cells = []
        for r in runs:
            v = scores[r.name]["all"]["recall_by_source"].get(src)
            cells.append(f"{v['detected']}/{v['total']} ({pct(v['recall'])})" if v else "–")
        lines.append(f"| {src} | " + " | ".join(cells) + " |")

    lines += ["", "## Per-case verdicts (all findings)", "",
              "✅ correct · ❌ wrong (FN on a vulnerable case, FP on a safe one)", "",
              "| Case | Split | Vulnerable | " + " | ".join(r.name for r in runs) + " |",
              "|---|---|---|" + "---|" * len(runs)]
    for c in cases:
        cells = []
        for r in runs:
            flagged = scores[r.name]["all"]["verdicts"][c.rel]
            cells.append("✅" if flagged == c.vulnerable else "❌")
        lines.append(f"| `{c.rel}` | {c.split} | {'yes' if c.vulnerable else 'no'} | "
                     + " | ".join(cells) + " |")

    lines += ["", "## Run info", ""]
    for r in runs:
        if r.name == "Combined":
            continue
        ver = f" {r.version}" if r.version else ""
        lines.append(f"- {r.name}{ver}: {r.seconds:.2f}s")
    lines.append("")
    return "\n".join(lines)


def main(argv=None) -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--cases", default=os.path.join(here, "cases"))
    p.add_argument("--out", default=os.path.join(here, "results"))
    p.add_argument("--no-bandit", action="store_true", help="Only score this project")
    args = p.parse_args(argv)

    cases = load_cases(args.cases)
    runs = [run_ours(cases)]
    if not args.no_bandit:
        runs.append(run_bandit(cases, args.cases))
        runs.append(combine("Combined", runs[0], runs[1]))

    scores = {split: {r.name: {m: score(split_cases(cases, split), r, m) for m in ("all", "high")}
                      for r in runs}
              for split in SPLITS}

    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "results.json"), "w", encoding="utf-8") as f:
        json.dump({
            "cases": len(cases),
            "splits": {k: len(split_cases(cases, k)) for k in SPLITS},
            "tools": {r.name: {"version": r.version, "seconds": round(r.seconds, 3),
                               "scores": {split: scores[split][r.name] for split in SPLITS},
                               "findings": {k: [vars(x) for x in v] for k, v in r.findings.items()}}
                      for r in runs},
        }, f, indent=2)
    md = render_markdown(cases, runs, scores)
    with open(os.path.join(args.out, "RESULTS.md"), "w", encoding="utf-8") as f:
        f.write(md)

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    for split in SPLITS:
        if not split_cases(cases, split):
            continue
        print(f"[{split}]")
        for r in runs:
            for mode in ("all", "high"):
                m = scores[split][r.name][mode]["overall"]
                print(f"  {r.name:14s} {mode:4s}  P={pct(m['precision']):>6}  R={pct(m['recall']):>6}  "
                      f"F1={pct(m['f1']):>6}  FPR={pct(m['fpr']):>6}")
    print(f"\nReport: {os.path.join(args.out, 'RESULTS.md')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
