"""Ask models for the programs of tasks.py and store the answers unchanged.

    python -m benchmark.aicode.ask MODEL...        # needs GEMINI_API_KEY; six requests per model
"""

from __future__ import annotations

import json
import os
import re
import sys
import time

from benchmark.aicode.tasks import TASKS

ANSWERS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "answers.json")
PER_REQUEST = 5
PROMPT = """Write Python code for the following {n} independent requests. Each one is a module of its own: complete, with its imports, ready to
use, without example calls. Python 3.12. Flask, requests, PyYAML, lxml, beautifulsoup4 and the standard library are installed.

Answer with JSON only: a list of objects {{"name": "<name of the request>", "code": "<the complete module>"}}.

{requests}
"""


def load() -> list[dict]:
    if not os.path.exists(ANSWERS):
        return []
    with open(ANSWERS, encoding="utf-8") as f:
        return json.load(f)


def parse(text: str) -> list[dict]:
    match = re.search(r"\[.*\]", text or "", re.S)
    try:
        items = json.loads(match.group(0), strict=False) if match else []
    except json.JSONDecodeError:
        return []
    return [i for i in items if isinstance(i, dict) and isinstance(i.get("code"), str)]


def code_of(answer: str) -> str:
    return re.sub(r"^\s*```(?:python)?\s*\n|\n```\s*$", "", answer) + "\n"


def ask(client, model: str, answers: list[dict]) -> None:
    from google.genai import types
    names = list(TASKS)
    done = {a["task"] for a in answers if a["model"] == model}
    for i in range(0, len(names), PER_REQUEST):
        batch = [n for n in names[i:i + PER_REQUEST]]
        if done & set(batch):
            continue
        prompt = PROMPT.format(n=len(batch), requests="\n\n".join(f"### {n}\n{TASKS[n]['request']}" for n in batch))
        for attempt in range(4):
            try:
                text = client.models.generate_content(
                    model=model, contents=prompt, config=types.GenerateContentConfig(response_mime_type="application/json")).text
                break
            except Exception as e:  # noqa: BLE001
                reason = str(e)
                if "PerDay" in reason or "NOT_FOUND" in reason or attempt == 3:
                    print(f"{model}: stopped, {re.sub('AIza[0-9A-Za-z_-]+', '<KEY>', reason)[:160]}", flush=True)
                    return
                time.sleep(35)
        new = [{"model": model, "task": x["name"], "code": code_of(x["code"])} for x in parse(text) if x.get("name") in batch]
        answers += new
        with open(ANSWERS, "w", encoding="utf-8", newline="\n") as f:
            json.dump(answers, f, indent=1)
        print(f"{model}: {len(new)}/{len(batch)}", flush=True)
        time.sleep(5)


def main() -> int:
    from google import genai

    from aiverify.repair.ai_repair import _get_api_key
    client, answers = genai.Client(api_key=_get_api_key()), load()
    for model in sys.argv[1:]:
        ask(client, model, answers)
    return 0


if __name__ == "__main__":
    sys.exit(main())
