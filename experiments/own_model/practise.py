"""The model writes several fixes for programs it has not trained on; the ones aiverify's checker accepts
become new training examples. The checker is the teacher, no human and no larger model is involved.

    python experiments/own_model/practise.py --adapter adapter --part 0 --parts 6 --tasks 60 --out new.jsonl
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from checker import check  # noqa: E402
from model import load, read, write  # noqa: E402
from programs import make  # noqa: E402

FIRST_SEED = 100_000  # make_data.py stays far below


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--adapter")
    ap.add_argument("--part", type=int, default=0)
    ap.add_argument("--parts", type=int, default=1)
    ap.add_argument("--tasks", type=int, default=60)
    ap.add_argument("--samples", type=int, default=4)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    programs = {e["vulnerable"]: e for e in (make(FIRST_SEED + args.part + args.parts * i) for i in range(args.tasks))}
    codes = list(programs)
    found = check([(c, None) for c in codes], workers=4)
    tokenizer, model = load(args.adapter)
    tries = []
    for code, finding in zip(codes, found):
        if finding:
            fixes = {f for f in map(read, write(tokenizer, model, code, finding, args.samples, temperature=0.9)) if f and f.strip() != code.strip()}
            tries += [(code, finding, f) for f in fixes]
            print(len(tries), end=" ", flush=True)
    verdicts = check([(c, f) for c, _, f in tries], workers=4)
    solved = {c for (c, _, _), ok in zip(tries, verdicts) if ok is True}
    with open(args.out, "w", encoding="utf-8") as f:
        for (code, finding, fix), ok in zip(tries, verdicts):
            if ok is True:
                f.write(json.dumps({"kind": programs[code]["kind"], "vulnerable": code, "finding": finding, "fixed": fix}) + "\n")
    print(f"\n{len(solved)} of {sum(map(bool, found))} programs solved, {sum(v is True for v in verdicts)} of {len(tries)} fixes accepted")


if __name__ == "__main__":
    main()
