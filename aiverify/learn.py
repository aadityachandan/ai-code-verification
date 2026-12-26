"""Label the library functions a project uses, with a language model, for later scans.

    aiverify-learn src/ -o rules.json            # needs GEMINI_API_KEY
    aiverify src/ --rules rules.json             # no model needed from here on

Only the NAMES of library functions are sent ("fabric.Connection().run"), never code or the
project's own function names. Each request covers 200 names; labels that a second, independent
question does not confirm are dropped.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import random
import re
import sys
import time
from collections import Counter

from aiverify.cli import iter_python_files
from aiverify.detectors.library_rules import CATEGORIES, library_calls, rules, validate

BATCH = 200
# Modules whose dangerous functions the scanner models by hand, or that have none.
KNOWN = {"os", "subprocess", "pickle", "marshal", "yaml", "re", "json", "logging", "typing", "datetime", "time",
         "math", "random", "collections", "itertools", "functools", "enum", "dataclasses", "abc", "copy", "uuid",
         "hashlib", "warnings", "argparse", "unittest", "pytest", "numpy", "__future__", "inspect", "operator",
         "string", "decimal", "contextlib", "traceback", "types", "weakref", "threading", "secrets", "hmac"}

PROMPT = """You label Python library functions for a security scanner that tracks attacker-controlled data.
For each function below that you KNOW, decide whether it is:
- a "sink": passing attacker-controlled text as one of its arguments is a vulnerability BY ITSELF.
  Categories: {categories}.
  command_injection = runs a shell command line; code_injection = evaluates text as Python code;
  sql_injection = runs SQL text; path_traversal = opens/writes/deletes the file at that path;
  deserialization = loading the data can execute code; ssrf = sends a request to that URL or host;
  template_injection = compiles the text as a template; xss = marks text as safe HTML.
- a "source": it returns data sent by a remote user or read from an untrusted network peer.
Leave out every other function, every function you do not know, and functions where the library already
handles hostile values. "()" in a name means the object returned by that call. When unsure, leave it out.

Answer with a JSON array only, e.g.
[{{"name": "fabric.Connection().run", "kind": "sink", "category": "command_injection", "arg": 0, "parameter": "command"}},
 {{"name": "websockets.connect().recv", "kind": "source"}}]
"arg" is the position of the dangerous argument (0 = first, not counting self), "parameter" its keyword name.

Functions:
{names}
"""


def collect(paths) -> Counter:
    """Library functions used in the files, most used first, without the project's own modules."""
    files = list(iter_python_files(paths))
    own = {os.path.splitext(os.path.basename(f))[0] for f in files}
    own |= {part for f in files for part in os.path.dirname(os.path.abspath(f)).split(os.sep)
            if part.isidentifier()}
    seen = Counter()
    for f in files:
        try:
            with open(f, encoding="utf-8") as fh:
                seen.update(names_in(fh.read(), own))
        except (OSError, SyntaxError, ValueError):
            continue
    return seen


def names_in(code: str, own=()) -> set[str]:
    tree = ast.parse(code)
    return {q for q in library_calls(tree).values()
            if (top := q.split(".")[0].split("(")[0]) not in KNOWN and top not in own and len(q) < 120
            and not q.endswith(".__init__")}


def parse(text: str, asked: set[str]) -> dict:
    """Rules from a model's answer: only for names that were asked, and only well-formed ones."""
    m = re.search(r"\[.*\]", text or "", re.S)
    try:
        items = json.loads(m.group(0)) if m else []
    except json.JSONDecodeError:
        return {}
    raw = {}
    for it in items:
        if isinstance(it, dict) and it.get("name") in asked:
            raw[it["name"]] = {"kind": it.get("kind"), "category": it.get("category"),
                               "arg": it.get("arg") if it.get("arg") is not None else 0,
                               "name": it.get("parameter") or None}
    return validate(raw)


def ask(llm, names, waits=(20, 60)) -> dict:
    prompt = PROMPT.format(categories=", ".join(CATEGORIES), names="\n".join(names))
    for wait in (*waits, None):
        try:
            return parse(llm(prompt), set(names))
        except Exception as exc:
            # "Overloaded, try again" is worth waiting for; a used-up quota is not.
            if wait is None or not re.search(r"\b50[0234]\b", str(exc)):
                raise
            time.sleep(wait)


def learn(names, llm, max_requests: int = 15, log=print) -> tuple[dict, list[str]]:
    """(confirmed rules, names that were labelled at all). Stops early, keeping what it has, when a
    request fails, e.g. because the daily quota is used up."""
    names = [n for n in names if n not in rules()]
    batches = [names[i:i + BATCH] for i in range(0, len(names), BATCH)][:max(1, max_requests - 1)]
    first, done = {}, []
    for i, batch in enumerate(batches, 1):
        try:
            first.update(ask(llm, batch))
        except Exception as exc:
            log(f"stopped at request {i} of {len(batches)}: {type(exc).__name__}: {str(exc)[:160]}")
            break
        done += batch
    if not first:
        return {}, done
    # Ask again about the positives, hidden among harmless names, in another order.
    rng = random.Random(0)
    rest = [n for n in done if n not in first]
    mixed = [*first, *rng.sample(rest, min(len(rest), max(20, len(first) // 2)))]
    rng.shuffle(mixed)
    second = {}
    try:
        for i in range(0, len(mixed), BATCH):
            second.update(ask(llm, mixed[i:i + BATCH]))
    except Exception as exc:
        log(f"confirmation failed, unconfirmed labels are dropped: {type(exc).__name__}: {str(exc)[:160]}")
    agreed = {n: r for n, r in first.items() if second.get(n) == r
              or second.get(n) and {**second[n], "name": None} == {**r, "name": None}}
    log(f"{len(done)} functions asked, {len(first)} labelled, {len(agreed)} confirmed")
    return agreed, done


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="aiverify-learn", description=__doc__.split("\n")[0])
    ap.add_argument("paths", nargs="+")
    ap.add_argument("-o", "--output", default="aiverify-rules.json")
    ap.add_argument("--max-requests", type=int, default=15)
    ap.add_argument("--dry-run", action="store_true", help="print the names that would be sent")
    args = ap.parse_args(argv)
    names = [n for n, _ in collect(args.paths).most_common()]
    if args.dry_run:
        print("\n".join(names))
        return 0
    from aiverify.repair.ai_repair import gemini_text_llm
    llm = gemini_text_llm()
    if llm is None:
        print("GEMINI_API_KEY is not set (or google-genai is not installed).", file=sys.stderr)
        return 2
    print(f"Sending the names of {len(names)} library functions (no code) to the model.")
    found, _ = learn(names, llm, args.max_requests)
    old = {}
    if os.path.exists(args.output):
        with open(args.output, encoding="utf-8") as f:
            old = validate(json.load(f))
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(dict(sorted({**old, **found}.items())), f, indent=1)
    print(f"Wrote {len({**old, **found})} rules to {args.output}. Read them before you rely on them.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
