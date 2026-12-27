"""Fixes for programs that had no part in the training: the vulnerable programs of the labelled benchmark
and those written by AI models (benchmark/aicode).

    python experiments/own_model/exam.py --name base --part 0 --parts 4 --out exam-base-0.json [--adapter adapter]
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [HERE, ROOT]
from checker import check  # noqa: E402
from model import load, read, write  # noqa: E402


def programs() -> list[dict]:
    out = []
    for path in sorted(glob.glob(os.path.join(ROOT, "benchmark", "cases", "*", "*vuln_*.py"))):
        with open(path, encoding="utf-8") as f:
            head, code = f.read().split("\n", 1)  # the first line holds the label
        out.append({"set": "benchmark", "id": os.path.relpath(path, os.path.join(ROOT, "benchmark", "cases")).replace(os.sep, "/"), "code": code})
    results, answers = (os.path.join(ROOT, "benchmark", *p) for p in (("results", "aicode.json"), ("aicode", "answers.json")))
    if os.path.exists(results):
        with open(results, encoding="utf-8") as f, open(answers, encoding="utf-8") as g:
            for truth, answer in zip(json.load(f), json.load(g)):
                if truth["works"] and truth["attack"]:
                    out.append({"set": "aicode", "id": f"{answer['model']}/{answer['task']}", "task": answer["task"], "code": answer["code"]})
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--name", required=True)
    ap.add_argument("--adapter")
    ap.add_argument("--part", type=int, default=0)
    ap.add_argument("--parts", type=int, default=1)
    ap.add_argument("--samples", type=int, default=3)
    ap.add_argument("--limit", type=int)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    items = programs()[args.part::args.parts][:args.limit]
    for item, finding in zip(items, check([(i["code"], None) for i in items], workers=4)):
        item["finding"] = finding
    tokenizer, model = load(args.adapter)
    pairs = []
    for item in items:
        item["fixes"] = []
        if item["finding"]:
            for fix in map(read, write(tokenizer, model, item["code"], item["finding"], args.samples)):
                item["fixes"].append(fix if fix and fix.strip() != item["code"].strip() else None)
                pairs.append((item, len(item["fixes"]) - 1))
            print(len(pairs), end=" ", flush=True)
        item["accepted"] = [False] * len(item["fixes"])
    asked = [(i, n) for i, n in pairs if i["fixes"][n]]
    for (item, n), ok in zip(asked, check([(i["code"], i["fixes"][n]) for i, n in asked], workers=4)):
        item["accepted"][n] = ok is True
    real = [(i, n) for i, n in asked if i["set"] == "aicode" and i["accepted"][n]]
    if real:  # and does the program still do its job, and resist the real attacks?
        from benchmark.aicode.container import judge
        for (item, n), truth in zip(real, judge([{"task": i["task"], "code": i["fixes"][n]} for i, n in real], parallel=3)):
            item.setdefault("truth", {})[n] = truth
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"name": args.name, "items": items}, f, indent=1)
    first = sum(bool(i["accepted"]) and i["accepted"][0] for i in items)
    print(f"\n{args.name}: {len(items)} programs, first answer accepted {first}, any accepted {sum(any(i['accepted']) for i in items)}")


if __name__ == "__main__":
    main()
