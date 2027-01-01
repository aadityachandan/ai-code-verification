"""Multi-stage patch verification.

A candidate patch is only trusted if it passes these independent checks:

1. Syntax      - the patched file parses.
2. Program     - it is still the same program: nothing it offers or reads is gone, and it uses
                 no invented modules or undefined names (structure.py).
3. Security    - re-running the static analyser shows the targeted issues are
                 gone and no new issue types were introduced. For hardcoded
                 secrets, the value must also be gone from the patched source.
4. Behaviour   - differential property-based testing (Hypothesis) in a
                 sandboxed subprocess: every top-level function must return the
                 same value as the original on generated inputs. Environment variables
                 that replace a secret are set to the old value for the comparison.
5. Effect      - on harmless input the patch must still do the job: run the same command,
                 send the same query, open the same file... (effects.py). A fix that does
                 may refuse or clean special input without failing the behaviour check.
6. Exploit     - the attack that works on the original, plus bypass variations and
                 payloads built from the patch's own checks, must all fail (attacks.py).

The report holds a status for the whole patch and one for every finding: when a file has two
bugs and only one could be fixed, that one is still VERIFIED.
"""

from __future__ import annotations

import ast
import json
import os
from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import Optional

from aiverify.analyzer.engine import detect_issues
from aiverify.repair.minimal import follow_line
from aiverify.verifier.sandbox import run_harness
from aiverify.verifier.structure import differences
from aiverify.verifier.secret_check import (SECRET_TYPES, find_secrets, leaked_secrets,
                                            replaced_by_text, replacement_env)

PASS, FAIL, SKIP, WARN = "pass", "fail", "skipped", "warn"

VERIFIED = "VERIFIED"  # all stages pass
PARTIAL = "PARTIAL"    # safer than before, but not fully verified
REJECTED = "REJECTED"  # broken, made things worse, or fixed nothing
OPEN = "OPEN"          # for one finding: it is still there
STILL_THERE = "The scanner still finds it"
STYLE = {"BroadException", "EmptyExcept"}
UNTRIED = "Only the new scan says so: this code could not be tried out in the sandbox"


@dataclass
class StageResult:
    name: str
    status: str
    message: str
    details: dict = field(default_factory=dict)


@dataclass
class VerificationReport:
    status: str
    stages: list[StageResult]
    resolved: list[str] = field(default_factory=list)
    remaining: list[str] = field(default_factory=list)
    new_issues: list[str] = field(default_factory=list)
    patched_issues: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)  # {"type", "line", "status", "reason"} for each target

    @property
    def verified(self) -> bool:
        return self.status == VERIFIED

    def stage(self, name: str) -> Optional[StageResult]:
        return next((s for s in self.stages if s.name == name), None)

    def feedback(self) -> str:
        """Human/LLM-readable summary of why the patch is not fully verified."""
        lines = []
        for s in self.stages:
            if s.status in (FAIL, WARN):
                lines.append(f"- {s.name.upper()} check {s.status}: {s.message}")
                for f in s.details.get("diverged", []) + s.details.get("stricter", []):
                    cx = f.get("counterexample") or f.get("refuses") or f.get("changes")
                    if cx:
                        lines.append(
                            f"    {f['function']}{cx['args']}: original {cx['original']}, "
                            f"patched {cx['patched']}"
                        )
                    elif f.get("reason"):
                        lines.append(f"    {f['function']}: {f['reason']}")
        return "\n".join(lines) or "All checks passed."

    def to_dict(self) -> dict:
        d = asdict(self)
        d["verified"] = self.verified
        return d


def _type_counts(issues: list[dict]) -> Counter:
    return Counter(i["type"] for i in issues)


class PatchVerifier:
    def __init__(self, behaviour_timeout: float = 30.0, max_examples: int = 50,
                 strict_exceptions: bool = False, adversarial: bool = True):
        self.behaviour_timeout = behaviour_timeout
        self.max_examples = max_examples
        # False: if both versions raise on an input they count as equivalent,
        # even if the exception type differs (e.g. NameError -> ValueError).
        self.strict_exceptions = strict_exceptions
        # True: attack the patch with every bypass variation, not only the original exploit.
        self.adversarial = adversarial

    # ------------------------------------------------------------ stage 1 --
    def verify_syntax(self, code):
        try:
            ast.parse(code)
            return True, "Syntax is valid"
        except SyntaxError as e:
            return False, f"Syntax Error: {e}"

    # ------------------------------------------------------------ stage 2 --
    @staticmethod
    def check_program(original: str, patched: str) -> StageResult:
        try:
            found = differences(original, patched)
        except (SyntaxError, ValueError):
            return StageResult("program", SKIP, "The original code could not be read")
        if found:
            return StageResult("program", FAIL, "This is no longer the same program: " + "; ".join(found[:5]), {"differences": found})
        return StageResult("program", PASS, "Still the same program: functions, inputs and names are all there")

    # ------------------------------------------------------------ stage 3 --
    def check_security(self, original_issues: list[dict], patched_code: str,
                       targets: Optional[list[dict]] = None):
        analysis = detect_issues(patched_code)
        if analysis is None:
            return StageResult("security", FAIL, "Patched code could not be analysed"), [], [], [], []

        patched_issues = analysis["issues"]
        before = _type_counts(original_issues)
        after = _type_counts(patched_issues)
        target_types = _type_counts(targets if targets is not None else original_issues)

        resolved, remaining = [], []
        for t, n in target_types.items():
            fixed = max(0, min(n, before[t] - after[t]))
            resolved += [t] * fixed
            remaining += [t] * (n - fixed)
        # A broad `except` around the new check is a matter of taste, not a new problem
        new = [t for t, n in after.items() for _ in range(max(0, n - before[t])) if t not in STYLE]

        if new:
            stage = StageResult("security", FAIL, f"Patch introduced new issues: {', '.join(new)}")
        elif remaining:
            stage = StageResult("security", FAIL, f"Issues still present: {', '.join(remaining)}")
        else:
            stage = StageResult("security", PASS,
                                f"All {len(resolved)} targeted issue(s) resolved, none introduced")
        stage.details = {"resolved": resolved, "remaining": remaining, "new": new,
                         "downgraded": self._downgraded(original_issues, patched_issues, targets, new)}
        return stage, resolved, remaining, new, patched_issues

    @staticmethod
    def _downgraded(original_issues, patched_issues, targets, new) -> list[str]:
        """Findings that are only "new" because a confirmed vulnerability became a note about
        the API itself: os.system(attacker input) -> os.system(cleaned input). Static analysis
        cannot tell whether the cleaning is right, so verify() accepts these only when the
        attack stage passes."""
        fixed = {i.get("cwe") for i in (targets if targets is not None else original_issues)
                 if i.get("taint") == "tainted"}
        notes = Counter(i["type"] for i in patched_issues
                        if i.get("taint") == "clean" and i.get("cwe") in fixed)
        return new if new and not Counter(new) - notes else []

    # ------------------------------------------------------------ stage 4 --
    def check_behaviour(self, original: str, patched: str) -> StageResult:
        secret_env = replacement_env(original, patched)
        payload = {"original": original, "patched": patched,
                              "secrets": [v for _, v in find_secrets(original)],
                              "secret_env": secret_env,
                              "max_examples": self.max_examples,
                              "strict_exceptions": self.strict_exceptions}
        # The sandbox runs in a throwaway folder; without a fixed location Hypothesis
        # rebuilds its Unicode tables on every run, which takes several seconds.
        cache = os.path.join(os.path.expanduser("~"), ".cache", "aiverify", "hypothesis")
        proc = run_harness("sandbox_harness.py", [payload], self.behaviour_timeout, flags=("-E",),
                           env={"HYPOTHESIS_STORAGE_DIRECTORY": cache})[0]
        if proc["timeout"]:
            return StageResult("behaviour", WARN,
                               f"Inconclusive: sandbox timed out after {self.behaviour_timeout:.0f}s "
                               "(possible infinite loop)")
        try:
            report = json.loads(proc["out"])
        except json.JSONDecodeError:
            err = (proc["err"] or "no output").strip().splitlines()[-1:]
            return StageResult("behaviour", WARN, f"Inconclusive: sandbox error ({' '.join(err)})")

        funcs = report["functions"]
        diverged = [f for f in funcs if f["status"] == "diverged"]
        equivalent = [f for f in funcs if f["status"] == "equivalent"]
        stricter = [f for f in equivalent if f.get("refuses") or f.get("changes")]
        details = {"functions": funcs, "diverged": diverged, "stricter": stricter,
                   "load_errors": report.get("load_errors"),
                   "sink_calls": report.get("sink_calls", []),
                   "secret_env": sorted(secret_env)}

        if report.get("secret_leaked"):
            details["secret_leaked"] = True
            return StageResult("behaviour", FAIL,
                               "The hardcoded secret is still produced by the patched code", details)
        if diverged:
            names = ", ".join(f["function"] for f in diverged)
            return StageResult("behaviour", FAIL, f"Behaviour changed in: {names}", details)
        if stricter:  # verify() accepts this when the patch still does its job on harmless input
            names = ", ".join(f["function"] for f in stricter)
            return StageResult("behaviour", FAIL, f"Behaviour changed for some input in: {names}", details)
        errors = [f for f in funcs if f["status"] == "error"]
        if errors:
            first = errors[0]
            reason = (first.get("reason") or "unknown error").splitlines()[0][:200]
            return StageResult("behaviour", WARN,
                               f"Inconclusive: test harness error in {first['function']} ({reason})",
                               details)
        if not equivalent:
            return StageResult("behaviour", SKIP,
                               "No testable top-level functions; behaviour not compared", details)
        examples = sum(f.get("examples", 0) for f in equivalent)
        return StageResult("behaviour", PASS,
                           f"{len(equivalent)} function(s) equivalent on {examples} generated inputs"
                           + (f" with {', '.join(sorted(secret_env))} set in the environment"
                              if secret_env else ""),
                           details)

    @staticmethod
    def _excuse(behaviour: StageResult, effect: StageResult) -> None:
        """Refusing or cleaning special input is what a fix is for, if it still does its job on harmless input."""
        stricter = behaviour.details.get("stricter")
        if behaviour.status != FAIL or not stricter or behaviour.details["diverged"] or behaviour.details.get("secret_leaked"):
            return
        works = effect.details.get("working", [])
        if all(("" if f["function"] == "<module>" else f["function"]) in works for f in stricter):
            refused = next((f["refuses"]["args"] for f in stricter if f.get("refuses")), None)
            behaviour.status = PASS
            behaviour.message = "Same results on plain input" + (
                f"; it refuses some input that the original accepted, such as {refused}" if refused
                else "; special characters are treated differently")

    # ------------------------------------------------------------ stage 5 --
    def check_effect(self, original: str, patched: str, issues: list[dict]) -> StageResult:
        """Does the patch still do on harmless input what the original did with it?"""
        from aiverify.verifier import effects
        from aiverify.verifier.exploit import CATEGORY, _top_level_functions

        categories = sorted({CATEGORY[i["type"]] for i in issues if i.get("type") in CATEGORY})
        if not categories:
            return StageResult("effect", SKIP, "No injection-class findings to compare")
        functions = _top_level_functions(original)
        found = {c: effects.compare(original, patched, c, functions) for c in categories}
        verdict = {effects.GONE: FAIL, effects.DIFFERENT: FAIL, effects.UNCLEAR: WARN, effects.LISTED: WARN,
                   effects.SAME: PASS, effects.UNSEEN: SKIP}
        by_category = {c: (verdict[r.status], r.message) for c, r in found.items()}
        fine, units = (effects.SAME, effects.LISTED), set().union(*(r.units for r in found.values()))
        details = {"by_category": by_category, "refused": sorted({v for r in found.values() for v in r.refused}),
                   "working": sorted(u for u in units if any(r.units.get(u) in fine for r in found.values())
                                     and all(r.units.get(u, effects.UNSEEN) in (*fine, effects.UNSEEN) for r in found.values()))}
        for status in (FAIL, WARN):
            messages = [m for s, m in by_category.values() if s == status]
            if messages:
                return StageResult("effect", status, "; ".join(messages), details)
        same = next((r for r in found.values() if r.status == effects.SAME), None)
        if same is None:
            return StageResult("effect", SKIP, "The effect of harmless input could not be observed", details)
        refused = f", but refuses {same.refused[0]!r}" if same.refused else ""
        return StageResult("effect", PASS, f"Does the same as before with harmless input such as {same.accepted[0]!r}{refused}", details)

    # ------------------------------------------------------------ stage 6 --
    def check_exploit(self, original: str, patched: str, issues: list[dict]) -> StageResult:
        """Replay the exploits that work on the original against the patch."""
        from aiverify.verifier.exploit import (CATEGORY, CONDITIONAL, CONFIRMED, _top_level_functions, attack,
                                               breakage, confirm)

        targets = [i for i in issues if i.get("type") in CATEGORY]
        if not targets:
            return StageResult("exploit", SKIP, "No injection-class findings to replay")
        verdicts = confirm(original, targets)
        phases: dict[str, tuple] = {}
        for i, v in zip(targets, verdicts):
            if v.status == CONFIRMED:
                phases[CATEGORY[i["type"]]] = ("module", "handler")
        for i, v in zip(targets, verdicts):
            # Reachable only through a function's arguments: attack those arguments too.
            if v.status == CONDITIONAL:
                phases[CATEGORY[i["type"]]] = ("module", "handler", "call")
        for cat in sorted({CATEGORY[i["type"]] for i in targets}):
            broken = breakage(patched, cat, functions=_top_level_functions(original))
            if broken and not breakage(original, cat):
                return StageResult("exploit", WARN, "Inconclusive: the patched program crashes on every "
                                   f"input, so it could not be attacked ({broken})")
        if not phases:
            return StageResult("exploit", SKIP, "No exploit reproduced on the original code", {"tried": []})
        surviving, tried = {}, 0
        for cat in sorted(phases):
            hits, n = attack(patched, cat, full=self.adversarial, phases=phases[cat])
            tried += n
            if hits:
                surviving[cat] = hits
        if surviving:
            def show(cat, hits):
                h = hits[0]
                return (f"{cat}: payload {h['payload']!r} made line {h['line']} {h['sink']} "
                        f"receive: {h['value']} ({len({x['payload'] for x in hits})} attack(s) succeed)")
            return StageResult("exploit", FAIL,
                               "Exploit still works after the patch: " +
                               "; ".join(show(c, h) for c, h in surviving.items()),
                               {"surviving": surviving, "tried": sorted(phases), "attacks": tried})
        return StageResult("exploit", PASS,
                           f"Exploit replayed on original ({', '.join(sorted(phases))}) no longer "
                           f"works on the patch; {tried} attack variations tried",
                           {"eliminated": sorted(phases), "tried": sorted(phases), "attacks": tried})

    # ----------------------------------------------------------- pipeline --
    def verify(self, original: str, patched: str, original_issues: list[dict],
               targets: Optional[list[dict]] = None, check_behaviour: bool = True,
               check_exploit: bool = False) -> VerificationReport:
        ok, msg = self.verify_syntax(patched)
        stages = [StageResult("syntax", PASS if ok else FAIL, msg)]
        if not ok:
            wanted = targets if targets is not None else original_issues
            return VerificationReport(REJECTED, stages, remaining=[i["type"] for i in wanted], findings=[
                {"type": i["type"], "line": i.get("line"), "status": OPEN, "reason": msg} for i in wanted])

        changed = self.check_program(original, patched)
        stages.append(changed)
        sec, resolved, remaining, new, patched_issues = self.check_security(
            original_issues, patched, targets)
        stages.append(sec)

        target_types = {i["type"] for i in (original_issues if targets is None else targets)}
        checks_secret = bool(target_types & set(SECRET_TYPES))
        if checks_secret:
            leaked = leaked_secrets(find_secrets(original), patched)
            if leaked:
                names = ", ".join(sorted({n or "unnamed value" for n in leaked}))
                resolved, remaining = self._unresolve_secrets(sec, resolved, remaining)
                sec.status = FAIL
                sec.message = ("Hardcoded secret is still in the patched code (for example as a "
                               f"fallback or split string): {names}")
            elif made_up := replaced_by_text(original, patched):
                resolved, remaining = self._unresolve_secrets(sec, resolved, remaining)
                sec.status = FAIL
                sec.message = f"The secret was only replaced by another fixed text: {', '.join(made_up)}"

        if check_behaviour:
            stages.append(self.check_behaviour(original, patched))
        else:
            stages.append(StageResult("behaviour", SKIP, "Behaviour check disabled"))

        if checks_secret and stages[-1].details.get("secret_leaked"):
            resolved, remaining = self._unresolve_secrets(sec, resolved, remaining)
        if (check_behaviour or check_exploit) and changed.status != FAIL:
            effect = self.check_effect(original, patched, targets or original_issues)
        else:
            effect = StageResult("effect", SKIP, "Not compared")
        self._excuse(stages[-1], effect)
        beh = stages[-1].status
        stages.append(effect)
        exp = SKIP
        if check_exploit:
            stages.append(self.check_exploit(original, patched, targets or original_issues))
            exp = stages[-1].status
        downgraded = sec.details.get("downgraded")
        if exp == PASS and sec.status == FAIL and downgraded and not remaining:
            sec.status, new = PASS, []
            sec.message = (f"All {len(resolved)} targeted issue(s) resolved; {', '.join(downgraded)} "
                           "remains as a note on cleaned data, which the attack stage could not break")
        if exp == FAIL:
            status = PARTIAL if (not new and resolved) else REJECTED
        elif sec.status == PASS and beh in (PASS, SKIP) and effect.status in (PASS, SKIP) and exp != WARN:
            status = VERIFIED
        elif not new and resolved:
            status = PARTIAL
        else:
            status = REJECTED

        if status == REJECTED and new and set(new) == {"ArgumentInjection"} and resolved and exp != FAIL and \
                set(resolved) & {"CommandInjection", "OSCommand"}:
            status = PARTIAL  # no shell any more; a value that starts with "-" can still be read as an option
        if FAIL in (changed.status, effect.status):
            status = REJECTED  # removing the feature, or doing something else instead, is not a fix
        findings = self._by_finding(original, patched, targets if targets is not None else original_issues,
                                    Counter(remaining), patched_issues, stages)
        if status == VERIFIED and any(f["status"] != VERIFIED for f in findings):
            status = PARTIAL  # nothing was seen to go wrong, but for one of them nothing was seen at all
        return VerificationReport(status, stages, resolved, remaining, new, patched_issues, findings)

    @staticmethod
    def _by_finding(original, patched, targets, remaining: Counter, patched_issues, stages) -> list[dict]:
        """The result for each finding on its own."""
        from aiverify.verifier.exploit import CATEGORY

        stage = {s.name: s for s in stages}
        left = set()  # which findings are still there: of each type the ones nearest to what the re-scan reports
        for kind, count in remaining.items():
            of_kind = [n for n, i in enumerate(targets) if i["type"] == kind]
            now = {n: follow_line(original, patched, targets[n].get("line") or 0) for n in of_kind}
            for line in [i.get("line") or 0 for i in patched_issues if i["type"] == kind] + [0] * count:
                open_ones = [n for n in of_kind if n not in left]
                if open_ones and len(of_kind) - len(open_ones) < count:
                    left.add(min(open_ones, key=lambda n: abs(now[n] - line)))
        surviving = stage["exploit"].details.get("surviving", {}) if "exploit" in stage else {}
        reported = {(CATEGORY.get(i["type"]), i.get("line")) for i in patched_issues}
        out = []
        for n, issue in enumerate(targets):
            category = CATEGORY.get(issue["type"])
            effect, why = stage["effect"].details.get("by_category", {}).get(category, (SKIP, ""))
            attacks = [h for h in surviving.get(category, []) if (category, h["line"]) not in reported]
            problems = [stage[s].message for s in ("syntax", "program") if stage[s].status == FAIL]
            if n in left:
                secret = issue["type"] in SECRET_TYPES
                problems.append(stage["security"].message if secret else STILL_THERE)
            status = OPEN if problems else VERIFIED
            if not problems:
                if stage["security"].details.get("new") and stage["security"].status == FAIL:
                    problems.append(stage["security"].message)
                if stage["behaviour"].status in (FAIL, WARN):
                    problems.append(stage["behaviour"].message)
                if effect in (FAIL, WARN):
                    problems.append(why)
                if attacks:
                    problems.append(f"An attack still works: {attacks[0]['sink']} received {attacks[0]['value']}")
                elif "exploit" in stage and stage["exploit"].status == WARN:
                    problems.append(stage["exploit"].message)
                elif category and "exploit" in stage and effect == SKIP and category not in stage["exploit"].details.get("tried", ()):
                    problems.append(UNTRIED)
                status = PARTIAL if problems else VERIFIED
            out.append({"type": issue["type"], "line": issue.get("line"), "status": status, "reason": problems[0] if problems else ""})
        return out

    @staticmethod
    def _unresolve_secrets(stage: StageResult, resolved: list[str], remaining: list[str]):
        still = [t for t in resolved if t in SECRET_TYPES]
        resolved = [t for t in resolved if t not in SECRET_TYPES]
        remaining = remaining + still
        stage.details.update(resolved=resolved, remaining=remaining)
        return resolved, remaining

    # ------------------------------------------------- backwards compat ----
    def basic_validation(self, code):
        analysis = detect_issues(code)
        if analysis is None:
            return False, "Invalid syntax"
        if analysis["issues"]:
            types = ", ".join(sorted({i["type"] for i in analysis["issues"]}))
            return False, f"Issues remain after fixing: {types}"
        return True, "Static re-analysis found no remaining issues"
