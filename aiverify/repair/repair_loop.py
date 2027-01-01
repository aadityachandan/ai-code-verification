"""Agentic generate -> verify -> feedback repair loop.

Attempt 0 is the deterministic, rule-based AST fixer (cheap, no API call). When one
of its fixes fails a check, the findings are fixed one by one and only the fixes that
pass are kept, so that a bad fix for one bug does not cost the good fix for another.
If that is not fully verified, the LLM is asked for a structured patch; every
patch goes through the PatchVerifier and, when it is rejected, the verifier's
report is sent back to the LLM as feedback for the next attempt.
The best candidate seen is returned, together with the full attempt history and
the result for every finding.
"""

from __future__ import annotations

import difflib
import time
from dataclasses import dataclass, field
from typing import Optional

from aiverify.analyzer.engine import detect_issues
from aiverify.repair.ai_repair import AIRepair
from aiverify.repair.minimal import follow_line
from aiverify.repair.patch import Patch, rule_patch
from aiverify.verifier.patch_verifier import (OPEN, PARTIAL, REJECTED, STILL_THERE, VERIFIED, PatchVerifier,
                                             VerificationReport)

_STATUS_RANK = {VERIFIED: 2, PARTIAL: 1, REJECTED: 0}
ONE_BY_ONE = 10  # findings; every one costs a full check


@dataclass
class Attempt:
    number: int
    source: str              # "rules", "rules, one by one" or "ai"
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
    issues: list[dict] = field(default_factory=list)
    refused: dict[int, str] = field(default_factory=dict)  # index of a finding -> why its own fix was thrown away

    @property
    def findings(self) -> list[dict]:
        """What became of each finding: {"type", "line", "status": VERIFIED | PARTIAL | OPEN, "reason"}"""
        if self.best:
            results = self.best.report.findings
        else:  # nothing was changed
            tried = [a.report.findings for a in self.attempts if a.report and len(a.report.findings) == len(self.issues)]
            results = [{**f, "status": OPEN} for f in tried[-1]] if tried else [
                {"type": i["type"], "line": i.get("line"), "status": OPEN, "reason": STILL_THERE} for i in self.issues]
        out = []
        for n, f in enumerate(results):
            if f["status"] == OPEN:
                why = self.refused.get(n) or f["reason"]
                f = {**f, "reason": "No automatic fix" if why in ("", STILL_THERE) else f"The fix was refused. {why}"}
            out.append(f)
        return out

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
            "findings": self.findings,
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
    verified = sum(f["status"] == VERIFIED for f in r.findings)
    return (_STATUS_RANK[r.status], verified, len(r.resolved), -len(r.new_issues), -attempt.number)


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

    def _verify(self, code: str, patch: Patch, issues: list[dict]) -> VerificationReport:
        return self.verifier.verify(code, patch.code, issues,
                                    check_behaviour=self.check_behaviour,
                                    check_exploit=self.check_exploit)

    def _one_by_one(self, code: str, issues: list[dict]) -> tuple[Optional[Patch], dict[int, str]]:
        """Fix one finding after the other and keep only what passes every check. Also says why a fix was not kept."""
        fixed, kept, refused = code, 0, {}
        for n, issue in enumerate(issues):
            found = (detect_issues(fixed) or {"issues": []})["issues"]
            line = follow_line(code, fixed, issue.get("line") or 0)
            same = [i for i in found if i["type"] == issue["type"]]
            if not same:
                continue  # an earlier fix removed it as well
            target = min(same, key=lambda i: abs((i.get("line") or 0) - line))
            patch = rule_patch(fixed, [target])
            if patch.code.strip() == fixed.strip():
                continue
            report = self.verifier.verify(fixed, patch.code, found, targets=[target], check_behaviour=self.check_behaviour,
                                          check_exploit=self.check_exploit)
            if report.verified:
                fixed, kept = patch.code, kept + 1
            else:
                refused[n] = report.findings[0]["reason"]
        patch = Patch(fixed, f"Deterministic AST rewrite rules, {kept} of {len(issues)} findings", confidence=60, source="rules")
        return patch if kept else None, refused

    def run(self, code: str, issues: list[dict]) -> RepairResult:
        if not issues:
            return RepairResult(code, code, VERIFIED)

        attempts: list[Attempt] = []
        refused: dict[int, str] = {}

        # Attempt 0: deterministic rules
        t0 = time.perf_counter()
        by_rules = rule_patch(code, issues)
        if by_rules.code.strip() != code.strip():
            report = self._verify(code, by_rules, issues)
            attempts.append(Attempt(0, "rules", by_rules, report,
                                    seconds=time.perf_counter() - t0))
            failed = report.status == REJECTED or any(f["status"] == PARTIAL for f in report.findings)
            if failed and 1 < len(issues) <= ONE_BY_ONE:
                t0 = time.perf_counter()
                patch, refused = self._one_by_one(code, issues)
                if patch and patch.code != by_rules.code:
                    attempts.append(Attempt(0, "rules, one by one", patch, self._verify(code, patch, issues),
                                            seconds=time.perf_counter() - t0))
        else:
            attempts.append(Attempt(0, "rules", None, None,
                                    error="No rule-based fix available for these issues"))

        # Attempts 1..N: LLM with verifier feedback
        ai_error = None
        if self.use_ai and not any(a.report and a.report.verified for a in attempts):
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
            return RepairResult(code, code, REJECTED, attempts, best=None, ai_error=ai_error, issues=issues,
                                refused=refused)
        return RepairResult(code, best.patch.code, best.report.status, attempts, best, ai_error, issues,
                            refused if best.source != "ai" else {})
