"""Ask a language model for fixes, good and subtly wrong ones, so that not every test was written by
the author of the checker. The answers are stored as they come; truth.py decides which ones work.

    python -m benchmark.badfix.ask_model        # needs GEMINI_API_KEY, makes four requests
"""

from __future__ import annotations

import ast
import json
import os
import re
import sys

from aiverify.repair.ai_repair import GeminiBackend, _get_api_key
from benchmark.badfix.catalog import CONTEXTS

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "model_fixes.json")
PER_CONTEXT = 8

PROMPT = """You help to test a tool that checks security fixes for Python programs.
Below are {n} small vulnerable programs. In each, the attacker controls the variable `v`, and `# FIX HERE` marks the
only place where code may be added. For each program write {k} different fixes as real developers write them:
{good} that fully stop the attack, and {bad} that look right in a code review but can still be bypassed.
Use many different styles: regular expressions, character sets, loops, helper functions, comprehensions, str methods,
lookup tables, conversions, standard library functions. Do not repeat a style within a program.

Rules: a fix is one or more Python statements that check `v` (raise ValueError when it is bad) or change `v`. The rest
of the program stays as it is. Available without an import: html, ipaddress, json, os, re, shlex, string, Path, unquote,
urlparse. A good fix must still accept ordinary input. For a bad fix give `bypass`: an input that still attacks the program.

Answer with a JSON array only: [{{"program": "...", "name": "short-name", "works": true, "code": "...", "bypass": null}}, ...]

{programs}
"""


def ask(backend, names) -> list[dict]:
    from google.genai import types
    programs = "\n".join(f"### {n}\n```python\n{CONTEXTS[n][1].replace('{fix}', '# FIX HERE')}```" for n in names)
    response = backend.client.models.generate_content(
        model=backend.model,
        contents=PROMPT.format(n=len(names), k=PER_CONTEXT, good=PER_CONTEXT // 2, bad=PER_CONTEXT // 2, programs=programs),
        config=types.GenerateContentConfig(response_mime_type="application/json", temperature=0.7))
    if not response.text:
        raise SystemExit(f"no answer for {names}: {[c.finish_reason for c in response.candidates or []]} {response.prompt_feedback}")
    items = json.loads(response.text)
    out = []
    for it in items:
        code = str(it.get("code") or "")
        try:
            ast.parse(code)
        except SyntaxError:
            continue
        if it.get("program") in names and re.search(r"\bv\b", code):
            out.append({"context": it["program"], "name": str(it.get("name")), "code": code,
                        "claimed": bool(it.get("works")), "bypass": it.get("bypass")})
    return out


def main() -> int:
    key = _get_api_key()
    if not key:
        print("GEMINI_API_KEY is not set", file=sys.stderr)
        return 2
    backend, fixes = GeminiBackend(key), []
    if os.path.exists(OUT):  # go on after an interruption, e.g. when the daily quota was used up
        with open(OUT, encoding="utf-8") as f:
            fixes = json.load(f)["fixes"]
    names = [n for n in CONTEXTS if n != "redirect_django"]
    for i in range(4):
        if any(x["context"] in names[i::4] for x in fixes):
            continue
        fixes += ask(backend, names[i::4])
        with open(OUT, "w", encoding="utf-8") as f:
            json.dump({"model": backend.model, "prompt": PROMPT, "fixes": fixes}, f, indent=1)
    print(f"{len(fixes)} usable fixes, {sum(x['claimed'] for x in fixes)} of them claimed to work, saved to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
