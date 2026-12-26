"""Questions for Z3. "No" means proven; anything else, including running out of time, does not count."""

from __future__ import annotations

import time

import z3


class OutOfTime(Exception):
    pass


class Solver:
    def __init__(self, question_ms: int = 1000, seconds: float = 2.5):
        self.question_ms, self.deadline = question_ms, time.monotonic() + seconds

    def _check(self, formulas):
        if time.monotonic() > self.deadline:
            raise OutOfTime
        solver = z3.Solver()
        solver.set("timeout", self.question_ms)
        solver.add(*formulas)
        return solver.check()

    def impossible(self, facts, *formulas) -> bool:
        return self._check([*facts, *formulas]) == z3.unsat

    def possible(self, facts) -> bool:
        return self._check(facts) == z3.sat
