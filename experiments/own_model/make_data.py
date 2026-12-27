"""Training examples for the fix-writing model: only pairs that aiverify's checker accepts.

    python experiments/own_model/make_data.py 2400 [first_seed]      # writes experiments/own_model/data/pairs.jsonl; needs Docker
"""

from __future__ import annotations

import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from checker import check  # noqa: E402
from programs import make  # noqa: E402

OUT = os.path.join(HERE, "data", "pairs.jsonl")


def main() -> None:
    count, first = int(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 0
    examples = {e["vulnerable"]: e for e in map(make, range(first, first + count))}  # without duplicates
    examples = list(examples.values())
    found = check([(e["vulnerable"], None) for e in examples])
    good = check([(e["vulnerable"], e["fixed"]) for e in examples])
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    total, kept = collections.Counter(e["kind"] for e in examples), collections.Counter()
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        for e, finding, ok in zip(examples, found, good):
            if finding and ok is True:
                kept[e["kind"]] += 1
                f.write(json.dumps({**e, "finding": finding}) + "\n")
    print({k: f"{kept[k]}/{n}" for k, n in sorted(total.items())}, sum(kept.values()), "kept")


if __name__ == "__main__":
    main()
