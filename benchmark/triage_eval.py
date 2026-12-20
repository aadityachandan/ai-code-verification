"""Evaluate the Phase 5 intelligence layer on the labelled benchmark corpus.

1. Ranking: does the exploitability score put true vulnerabilities above noise
   better than the ordering a user gets today (severity, then confidence)?
   A finding is a true positive when its file is labelled vulnerable and the
   finding's category matches the file's category; everything else is noise.
2. Retrieval: from the finding's text alone (CWE id withheld, no CWE filter), does
   BM25 retrieve a knowledge-base passage for the correct CWE?

    python -m benchmark.triage_eval [--out DIR]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from aiverify.analyzer.engine import detect_issues  # noqa: E402
from benchmark.run import OURS_MAP, load_cases, split_cases  # noqa: E402
from aiverify.triage.exploitability import CodeContext, score_issue  # noqa: E402
from aiverify.triage.retriever import default_index, query_for  # noqa: E402

SEV = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


# ------------------------------------------------------------------ data --

def collect(cases) -> list[dict]:
    rows = []
    for c in cases:
        with open(c.path, encoding="utf-8") as fh:
            code = fh.read()
        res = detect_issues(code)
        if not res:
            continue
        ctx = CodeContext(code)
        for i in res["issues"]:
            ex = score_issue(i, ctx, res["flow_edges"])
            rows.append({
                "case": c.rel, "split": c.split, "type": i["type"], "cwe": i.get("cwe"),
                "label": int(c.vulnerable and OURS_MAP.get(i["type"]) == c.category),
                "exploitability": ex.score,
                "severity_rank": SEV.get(i["severity"], 0) * 1000 + i.get("confidence", 0),
                "issue": i,
            })
    return rows


# --------------------------------------------------------------- metrics --

def roc_auc(rows, key) -> float:
    pos = [r[key] for r in rows if r["label"]]
    neg = [r[key] for r in rows if not r["label"]]
    if not pos or not neg:
        return float("nan")
    wins = sum(1.0 if p > n else 0.5 if p == n else 0.0 for p in pos for n in neg)
    return wins / (len(pos) * len(neg))


def average_precision(rows, key) -> float:
    """AP with ties broken pessimistically (noise first), so neither ranker benefits from ties."""
    ranked = sorted(rows, key=lambda r: (-r[key], r["label"]))
    hits, total, n_pos = 0, 0.0, sum(r["label"] for r in rows)
    for k, r in enumerate(ranked, 1):
        if r["label"]:
            hits += 1
            total += hits / k
    return total / n_pos if n_pos else float("nan")


def precision_at_r(rows, key) -> float:
    n_pos = sum(r["label"] for r in rows)
    ranked = sorted(rows, key=lambda r: (-r[key], r["label"]))[:n_pos]
    return sum(r["label"] for r in ranked) / n_pos if n_pos else float("nan")


def threshold(rows, t) -> dict:
    pos = [r for r in rows if r["label"]]
    neg = [r for r in rows if not r["label"]]
    kept_pos = sum(r["exploitability"] >= t for r in pos)
    cut_neg = sum(r["exploitability"] < t for r in neg)
    kept = sum(r["exploitability"] >= t for r in rows)
    return {"threshold": t, "recall_kept": kept_pos / len(pos) if pos else float("nan"),
            "noise_removed": cut_neg / len(neg) if neg else float("nan"),
            "precision": kept_pos / kept if kept else float("nan"), "shown": kept}


def ranking_report(rows) -> dict:
    return {
        "findings": len(rows), "true_vulns": sum(r["label"] for r in rows),
        "rankers": {
            name: {"roc_auc": roc_auc(rows, key), "average_precision": average_precision(rows, key),
                   "precision_at_R": precision_at_r(rows, key)}
            for name, key in (("severity + confidence (baseline)", "severity_rank"),
                              ("exploitability (Phase 5)", "exploitability"))
        },
        "thresholds": [threshold(rows, t) for t in (4.0, 7.0)],
    }


# ------------------------------------------------------------- retrieval --

def _norm_query(issue) -> str:
    return re.sub(r"\(line \d+\)", "", query_for(issue)).strip()


def retrieval_report(rows) -> dict:
    index = default_index()
    kb_cwes = {d["cwe"] for d in index.docs}
    queries = {}
    for r in rows:
        if r["cwe"] in kb_cwes:
            queries.setdefault(_norm_query(r["issue"]), r["cwe"])
    out = {"unique_queries": len(queries)}
    for label, expansion in (("BM25 + query expansion", True), ("BM25 only", False)):
        top1 = mrr = 0.0
        misses = []
        for q, cwe in queries.items():
            hits = index.search(q, k=len(index.docs), use_expansion=expansion)
            ranks = [k for k, (_, d) in enumerate(hits, 1) if d["cwe"] == cwe]
            if ranks and ranks[0] == 1:
                top1 += 1
            else:
                misses.append({"query": q, "expected": cwe,
                               "got": hits[0][1]["cwe"] if hits else None})
            mrr += 1 / ranks[0] if ranks else 0
        n = max(1, len(queries))
        out[label] = {"accuracy_at_1": top1 / n, "mrr": mrr / n, "misses": misses}
    return out


# ---------------------------------------------------------------- report --

def pct(x):
    return "n/a" if x != x else f"{100 * x:.1f}%"


def render(report) -> str:
    md = ["# Phase 5 evaluation: exploitability triage and grounded retrieval", "",
          "Generated by `python -m benchmark.triage_eval` on the labelled corpus in "
          "`benchmark/cases`. A finding counts as a true vulnerability when its file is "
          "labelled vulnerable and the finding's class matches the label; every other "
          "finding (correctness warnings, findings in safe files, wrong-class findings) "
          "counts as noise.", ""]
    for split, rep in report["ranking"].items():
        md += [f"## Ranking: {split} split ({rep['findings']} findings, {rep['true_vulns']} true)", "",
               "| Ranker | ROC AUC | Average precision | Precision@R |", "|---|---|---|---|"]
        for name, m in rep["rankers"].items():
            md.append(f"| {name} | {m['roc_auc']:.3f} | {pct(m['average_precision'])} | "
                      f"{pct(m['precision_at_R'])} |")
        md += ["", "| Show findings with exploitability >= | True vulns kept | Noise removed | "
               "Precision of what is shown | Findings shown |", "|---|---|---|---|---|"]
        for t in rep["thresholds"]:
            md.append(f"| {t['threshold']:g} | {pct(t['recall_kept'])} | {pct(t['noise_removed'])} | "
                      f"{pct(t['precision'])} | {t['shown']} |")
        md.append("")
    r = report["retrieval"]
    md += ["## Retrieval (CWE id withheld from the query)", "",
           f"{r['unique_queries']} distinct finding queries; a hit is a passage for the finding's CWE.", "",
           "| Retriever | Accuracy@1 | MRR |", "|---|---|---|"]
    for label in ("BM25 + query expansion", "BM25 only"):
        md.append(f"| {label} | {pct(r[label]['accuracy_at_1'])} | {r[label]['mrr']:.3f} |")
    misses = r["BM25 + query expansion"]["misses"]
    if misses:
        md += ["", "Misses (with expansion):", ""]
        md += [f"- `{m['query']}` expected {m['expected']}, got {m['got']}" for m in misses]
    md += ["", "In the product, retrieval is additionally filtered to the CWE the detector "
           "assigned, so citations always match the finding's class; the numbers above "
           "measure the retriever on its own.", ""]
    return "\n".join(md)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=os.path.join(ROOT, "benchmark", "results"))
    args = ap.parse_args(argv)
    cases = load_cases(os.path.join(ROOT, "benchmark", "cases"))
    rows = collect(cases)
    report = {"ranking": {s: ranking_report([r for r in rows if r["case"] in
                                             {c.rel for c in split_cases(cases, s)}])
                          for s in ("holdout", "dev", "all")},
              "retrieval": retrieval_report(rows)}
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "triage.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    md = render(report)
    with open(os.path.join(args.out, "TRIAGE.md"), "w", encoding="utf-8") as f:
        f.write(md)
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
