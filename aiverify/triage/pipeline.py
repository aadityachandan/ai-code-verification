"""Triage pipeline: score, rank and explain the findings of one file."""

from __future__ import annotations

from typing import Optional

from aiverify.triage.exploitability import CodeContext, score_issue
from aiverify.triage.explain import explain
from aiverify.triage.retriever import retrieve


def _snippet(code: str, line: int, radius: int = 2) -> str:
    lines = code.splitlines()
    lo, hi = max(0, line - 1 - radius), min(len(lines), line + radius)
    return "\n".join(f"{i + 1:>4}  {lines[i]}" for i in range(lo, hi))


def triage_one(code: str, issue: dict, ctx: CodeContext, flow_edges: list[dict],
               llm: Optional[callable] = None, k: int = 3) -> dict:
    """{"exploitability": ..., "explanation": ...} for a single finding."""
    passages = retrieve(issue, k=k)
    return {"exploitability": score_issue(issue, ctx, flow_edges).to_dict(),
            "explanation": explain(issue, passages, llm, _snippet(code, issue.get("line", 1)))}


def triage_issues(code: str, issues: list[dict], flow_edges: list[dict],
                  llm: Optional[callable] = None, k: int = 3) -> list[dict]:
    """Return issues sorted by exploitability (highest first), each with
    `exploitability` and `explanation` attached. Input dicts are not mutated."""
    ctx = CodeContext(code)
    out = [{**issue, **triage_one(code, issue, ctx, flow_edges, llm, k)} for issue in issues]
    out.sort(key=lambda i: (-i["exploitability"]["score"], i.get("line", 0)))
    return out
