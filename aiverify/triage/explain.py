"""Grounded explanations: every claim cites a retrieved knowledge-base passage.

Without an LLM the explanation is assembled from the passages themselves (fully
extractive, so it cannot hallucinate). With an LLM, the model may only use the numbered
passages, must cite them as [n], and any answer citing a passage that was not provided
is rejected in favour of the extractive version.
"""

from __future__ import annotations

import re
from typing import Optional

_CITE = re.compile(r"\[(\d+)\]")


def _first_sentences(text: str, n: int = 2) -> str:
    parts = re.split(r"(?<=[.!?])\s+", text.strip())
    return " ".join(parts[:n])


def extractive(issue: dict, passages: list[dict]) -> str:
    by_section = {}
    for i, p in enumerate(passages, 1):
        by_section.setdefault(p["section"], (i, p))
    lines = []
    if "definition" in by_section:
        i, p = by_section["definition"]
        lines.append(f"{_first_sentences(p['text'])} [{i}]")
    if "python" in by_section:
        i, p = by_section["python"]
        lines.append(f"{_first_sentences(p['text'], 1)} [{i}]")
    if "fix" in by_section:
        i, p = by_section["fix"]
        lines.append(f"Fix: {_first_sentences(p['text'])} [{i}]")
    if not lines and passages:
        lines.append(f"{_first_sentences(passages[0]['text'])} [1]")
    return " ".join(lines)


def build_prompt(issue: dict, passages: list[dict], snippet: str = "") -> str:
    refs = "\n".join(f"[{i}] ({p['source']}) {p['text']}" for i, p in enumerate(passages, 1))
    return (
        "You explain a static-analysis finding to a developer.\n"
        "Use ONLY the numbered reference passages below. Cite every factual sentence with its "
        "passage number like [1]. If the passages do not support a claim, leave it out.\n"
        "Write at most 4 sentences: what is wrong in THIS code, why it is dangerous, how to fix it.\n\n"
        f"Finding: {issue.get('type')} at line {issue.get('line')}: {issue.get('message')}\n"
        f"Code:\n{snippet}\n\nReferences:\n{refs}\n"
    )


def citations_valid(text: str, n_passages: int) -> bool:
    cited = [int(c) for c in _CITE.findall(text)]
    return bool(cited) and all(1 <= c <= n_passages for c in cited)


def explain(issue: dict, passages: list[dict], llm: Optional[callable] = None,
            snippet: str = "") -> dict:
    """Return {"text", "mode", "references"}. `llm` is any callable prompt -> text."""
    refs = [{"n": i, "source": p["source"], "url": p["url"], "cwe": p["cwe"]}
            for i, p in enumerate(passages, 1)]
    text, mode = extractive(issue, passages), "extractive"
    if llm is not None and passages:
        try:
            answer = (llm(build_prompt(issue, passages, snippet)) or "").strip()
            if citations_valid(answer, len(passages)):
                text, mode = answer, "llm-grounded"
            else:
                mode = "extractive (LLM answer rejected: missing or invalid citations)"
        except Exception as exc:  # network, quota, bad key: degrade, never fail the scan
            mode = f"extractive (LLM unavailable: {type(exc).__name__})"
    return {"text": text, "mode": mode, "references": refs}
