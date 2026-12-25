"""Fast score on the development CVEs (manifest.json), for use while changing the detector.

    python -m benchmark.realworld.dev_score [--save FILE] [--against FILE] [--misses CATEGORY]

Same files and measures as evaluate.py, scanned in parallel (about 20 seconds). Tune on these
CVEs only: the unseen set (UNSEEN.md) is scored once, at the end.
"""

from __future__ import annotations

import argparse
import json
import os
import time

from benchmark.realworld.evaluate import MANIFEST, ROOT, cache_path
from benchmark.realworld.evaluate_unseen import norm, scan_aiverify, scan_bandit, score

BANDIT_CACHE = os.path.join(os.path.dirname(MANIFEST), ".cache", "dev_bandit.json")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--save")
    ap.add_argument("--against", help="a file written by --save: show advisories that changed")
    ap.add_argument("--misses", help="list advisories of this class not localized")
    args = ap.parse_args(argv)
    t0 = time.perf_counter()
    with open(MANIFEST, encoding="utf-8") as f:
        entries = [dict(e, repo_in_dev=True) for e in json.load(f)]
    paths = sorted({p for e in entries for f in e["files"] for r in ("vulnerable_commit", "fix_commit")
                    if os.path.exists(p := cache_path(e["repo"], e[r], f["path"]))})
    ours, unparsed = scan_aiverify(ROOT, paths)
    if not os.path.exists(BANDIT_CACHE):
        with open(BANDIT_CACHE, "w", encoding="utf-8") as f:
            json.dump(scan_bandit(paths), f)
    with open(BANDIT_CACHE, encoding="utf-8") as f:
        bandit = json.load(f)
    rows = score(entries, {"aiverify": ours, "Bandit": bandit}, unparsed)
    print(f"{'class':20}{'n':>4} | aiverify loc det fix | Bandit loc det fix")
    for cat in ["all", *sorted({r["category"] for r in rows})]:
        sel = [r for r in rows if cat in ("all", r["category"])]
        cells = [[sum(r["tools"][t][m] for r in sel) for m in ("localized", "detected", "fix_sensitive")]
                 for t in ("aiverify", "Bandit")]
        print(f"{cat:20}{len(sel):>4} | " + " | ".join("{:>9}{:>4}{:>4}".format(*c) for c in cells))
    print(f"findings of all classes: {sum(map(len, ours.values()))} (Bandit "
          f"{sum(map(len, bandit.values()))}); {time.perf_counter() - t0:.0f}s")
    now = {r["ghsa"]: r["tools"]["aiverify"]["localized"] for r in rows}
    if args.against:
        with open(args.against, encoding="utf-8") as f:
            old = json.load(f)
        cats = {r["ghsa"]: r["category"] for r in rows}
        for word, a, b in (("gained", False, True), ("LOST", True, False)):
            ids = [g for g in now if old.get(g) is a and now[g] is b]
            print(word, len(ids), [f"{g} ({cats[g]})" for g in ids])
    if args.save:
        with open(args.save, "w", encoding="utf-8") as f:
            json.dump(now, f)
    if args.misses:
        by_id = {e["ghsa"]: e for e in entries}
        for r in rows:
            if r["category"] == args.misses and not now[r["ghsa"]]:
                e = by_id[r["ghsa"]]
                print(("bandit-hit " if r["tools"]["Bandit"]["localized"] else "both-miss  ") + r["ghsa"])
                for f in e["files"]:
                    p = cache_path(e["repo"], e["vulnerable_commit"], f["path"])
                    print("   ", os.path.relpath(p, ROOT).replace(os.sep, "/"), f["changed_lines"][:8],
                          [h for h in ours.get(norm(p), [])][:4])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
