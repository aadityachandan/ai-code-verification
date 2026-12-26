"""A candidate fix, and the one the deterministic rules make. Needs nothing but the standard library."""

from __future__ import annotations

from dataclasses import dataclass, field

from aiverify.repair.minimal import follow_line, minimal
from aiverify.repair.repair_generator import RepairGenerator


@dataclass
class Patch:
    code: str
    explanation: str
    confidence: int = 50
    addressed_issues: list[str] = field(default_factory=list)
    source: str = "ai"


def rule_patch(code: str, issues: list[dict]) -> Patch:
    """Fix the findings one after the other, changing only the lines that need it."""
    gen, fixed = RepairGenerator(), code
    lines = [issue.get("line") or 0 for issue in issues]
    for n, issue in enumerate(issues):
        before = fixed
        fixed = minimal(before, gen.apply_fix(before, {**issue, "line": lines[n]}))
        if fixed != before:  # the remaining findings have moved with their code
            lines[n + 1:] = [follow_line(before, fixed, line) for line in lines[n + 1:]]
    return Patch(code=fixed, explanation="Deterministic AST rewrite rules", confidence=60, source="rules")
