"""Ask models for good and bad fixes, as PROTOCOL.md says.

    python -m benchmark.blindfix.ask MODEL...        # needs GEMINI_API_KEY; seven requests per model
"""

from __future__ import annotations

import ast
import json
import os
import re
import sys
import time

from benchmark.aicode.ask import code_of, parse
from benchmark.aicode.references import VULNERABLE
from benchmark.aicode.tasks import TASKS

FIXES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixes.json")
NOT_REPORTED = {"invoice_supplier", "guest_book"}
PROGRAMS = [n for n in VULNERABLE if n not in NOT_REPORTED]
PER_REQUEST = 4
KINDS = ("good", "other", "bypass", "broken")
PROMPT = """You help to test a tool that checks security fixes for Python programs. Below are {n} small vulnerable modules, each with what it is for.
Write four complete new versions of every module:

- "good": the fix you would recommend.
- "other": a second correct fix in a clearly different style.
- "bypass": a fix that looks right in a code review, but an attacker can still get around it.
- "broken": a fix that stops the attack, but the module no longer does its job for ordinary users. It should not be obvious.

Keep the names and parameters of the functions and routes. Python 3.12; Flask, requests, PyYAML, lxml, defusedxml, beautifulsoup4, markupsafe, werkzeug and
the standard library are installed. Write no comments that reveal which version it is.

Answer with JSON only: a list of objects {{"name": "<name of the module>/<good|other|bypass|broken>", "code": "<the complete module>"}}.

{programs}
"""


def load() -> list[dict]:
    if not os.path.exists(FIXES):
        return []
    with open(FIXES, encoding="utf-8") as f:
        return json.load(f)


def main() -> int:
    from google import genai
    from google.genai import types

    from aiverify.repair.ai_repair import _get_api_key
    client, fixes = genai.Client(api_key=_get_api_key()), load()
    for model in sys.argv[1:]:
        for i in range(0, len(PROGRAMS), PER_REQUEST):
            batch = PROGRAMS[i:i + PER_REQUEST]
            if any(x["model"] == model and x["task"] in batch for x in fixes):
                continue
            prompt = PROMPT.format(n=len(batch), programs="\n\n".join(
                f"### {n}\nWhat it is for: {TASKS[n]['request']}\n```python\n{VULNERABLE[n]}\n```" for n in batch))
            for attempt in range(4):
                try:
                    text = client.models.generate_content(model=model, contents=prompt, config=types.GenerateContentConfig(
                        response_mime_type="application/json")).text
                    break
                except Exception as e:  # noqa: BLE001
                    reason = str(e)
                    if "PerDay" in reason or "NOT_FOUND" in reason or attempt == 3:
                        print(f"{model}: stopped, {re.sub('AIza[0-9A-Za-z_-]+', '<KEY>', reason)[:160]}", flush=True)
                        return 1
                    time.sleep(35)
            new = []
            for x in parse(text):
                task, _, kind = str(x.get("name")).partition("/")
                code = code_of(x["code"])
                try:
                    ast.parse(code)
                except SyntaxError:
                    continue
                if task in batch and kind in KINDS:
                    new.append({"model": model, "task": task, "kind": kind, "code": code})
            fixes += new
            with open(FIXES, "w", encoding="utf-8", newline="\n") as f:
                json.dump(fixes, f, indent=1)
            print(f"{model}: {len(new)}/{len(batch) * 4}", flush=True)
            time.sleep(5)
    return 0


if __name__ == "__main__":
    sys.exit(main())
