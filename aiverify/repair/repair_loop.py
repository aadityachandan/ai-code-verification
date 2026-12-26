"""Agentic generate -> verify -> feedback repair loop.

Attempt 0 is the deterministic, rule-based AST fixer (cheap, no API call).
If that is not fully verified, the LLM is asked for a structured patch; every
patch goes through the 3-stage PatchVerifier and, when it is rejected, the
verifier's report is sent back to the LLM as feedback for the next attempt.
The best candidate seen is returned, together with the full attempt history.
"""

from __future__ import annotations

import difflib
import time
from dataclasses import dataclass, field
from typing import Optional

from aiverify.repair.ai_repair import AIRepair, Patch
from aiverify.repair.minimal import follow_line, minimal
from aiverify.repair.repair_generator import RepairGenerator
from aiverify.verifier.patch_verifier import PARTIAL, REJECTED, VERIFIED, PatchVerifier, VerificationReport

_STATUS_RANK = {VERIFIED: 2, PARTIAL: 1, REJECTED: 0}


@dataclass
class Attempt:
    number: int
    source: str              # "rules" or "ai"
    patch: Optional[Patch]
    report: Optional[VerificationReport]
    error: Optional[str] = None
    seconds: float = 0.0

    def to_dict(self) -> dict:
        return {
            "number": self.number,
            "source": self.source,
            "explanation": self.patch.explanation if self.patch else None,
            "confidence": self.patch.confidence if self.patch else None,
            "code": self.patch.code if self.patch else None,
            "report": self.report.to_dict() if self.report else None,
            "error": self.error,
            "seconds": round(self.seconds, 2),
        }


@dataclass
class RepairResult:
    original_code: str
    fixed_code: str
    status: str
    attempts: list[Attempt] = field(default_factory=list)
    best: Optional[Attempt] = None
    ai_error: Optional[str] = None

    @property
    def diff(self) -> str:
        def lines(text):
            return [line + "\n" for line in text.splitlines()]

        return "".join(difflib.unified_diff(
            lines(self.original_code), lines(self.fixed_code),
            fromfile="original.py", tofile="fixed.py",
        ))

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "fixed_code": self.fixed_code,
            "diff": self.diff,
            "best_attempt": self.best.number if self.best else None,
            "attempts": [a.to_dict() for a in self.attempts],
            "ai_error": self.ai_error,
        }


def _score(attempt: Attempt) -> tuple:
    r = attempt.report
    if r is None:
        return (-1,)
    return (_STATUS_RANK[r.status], len(r.resolved), -len(r.new_issues), -attempt.number)


class RepairAgent:
    def __init__(self, ai: Optional[AIRepair] = None, verifier: Optional[PatchVerifier] = None,
                 max_ai_attempts: int = 3, use_ai: bool = True, check_behaviour: bool = True,
                 check_exploit: bool = False):
        self.ai = ai if ai is not None else (AIRepair() if use_ai else None)
        self.verifier = verifier or PatchVerifier()
        self.max_ai_attempts = max_ai_attempts
        self.use_ai = use_ai
        self.check_behaviour = check_behaviour
        self.check_exploit = check_exploit

    def _rule_patch(self, code: str, issues: list[dict]) -> Patch:
        gen = RepairGenerator()
        fixed = code
        lines = [issue.get("line") or 0 for issue in issues]
        for n, issue in enumerate(issues):
            before = fixed
            fixed = minimal(before, gen.apply_fix(before, {**issue, "line": lines[n]}))
            if fixed != before:  # the remaining findings have moved with their code
                lines[n + 1:] = [follow_line(before, fixed, line) for line in lines[n + 1:]]
        return Patch(code=fixed, explanation="Deterministic AST rewrite rules",
                     confidence=60, source="rules")

    def _verify(self, code: str, patch: Patch, issues: list[dict]) -> VerificationReport:
        return self.verifier.verify(code, patch.code, issues,
                                    check_behaviour=self.check_behaviour,
                                    check_exploit=self.check_exploit)

    def run(self, code: str, issues: list[dict]) -> RepairResult:
        if not issues:
            return RepairResult(code, code, VERIFIED)

        attempts: list[Attempt] = []

        # Attempt 0: deterministic rules
        t0 = time.perf_counter()
        rule_patch = self._rule_patch(code, issues)
        if rule_patch.code.strip() != code.strip():
            report = self._verify(code, rule_patch, issues)
            attempts.append(Attempt(0, "rules", rule_patch, report,
                                    seconds=time.perf_counter() - t0))
        else:
            attempts.append(Attempt(0, "rules", None, None,
                                    error="No rule-based fix available for these issues"))

        # Attempts 1..N: LLM with verifier feedback
        ai_error = None
        if self.use_ai and not (attempts[0].report and attempts[0].report.verified):
            if self.ai is None or not self.ai.available:
                ai_error = getattr(self.ai, "error", None) or "AI repair disabled"
            else:
                feedback = None
                if attempts[0].report:
                    feedback = ("A rule-based patch was tried first and was not fully verified:\n"
                                + attempts[0].report.feedback())
                for n in range(1, self.max_ai_attempts + 1):
                    t0 = time.perf_counter()
                    patch = self.ai.generate_patch(code, issues, feedback)
                    if patch is None:
                        attempts.append(Attempt(n, "ai", None, None, error=self.ai.error,
                                                seconds=time.perf_counter() - t0))
                        ai_error = self.ai.error
                        if self.ai.fatal:
                            break
                        continue
                    report = self._verify(code, patch, issues)
                    attempts.append(Attempt(n, "ai", patch, report,
                                            seconds=time.perf_counter() - t0))
                    if report.verified:
                        break
                    feedback = report.feedback()

        best = max(attempts, key=_score)
        if best.report is None or best.report.status == REJECTED:
            # Never hand back a patch that is broken or makes things worse.
            return RepairResult(code, code, REJECTED, attempts, best=None, ai_error=ai_error)
        return RepairResult(code, best.patch.code, best.report.status, attempts, best, ai_error)
