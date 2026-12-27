from aiverify.analyzer.engine import detect_issues
from aiverify.repair import repair_loop
from aiverify.repair.ai_repair import AIRepair
from aiverify.repair.patch import Patch
from aiverify.repair.repair_loop import RepairAgent
from aiverify.verifier.patch_verifier import REJECTED, VERIFIED, PatchVerifier

ORIGINAL = """import os

def run(cmd: str):
    os.system(cmd)
    return len(cmd)

def parse(s: str):
    try:
        return int(s)
    except:
        pass
"""

STILL_BAD = ORIGINAL  # unchanged: nothing fixed
GOOD = """import subprocess

def run(cmd: str):
    subprocess.run([cmd])
    return len(cmd)

def parse(s: str):
    try:
        return int(s)
    except ValueError:
        return None
"""


class ScriptedBackend:
    """Returns pre-baked patches and records the prompts it was sent."""

    def __init__(self, codes):
        self.codes = list(codes)
        self.prompts = []

    def complete(self, prompt):
        self.prompts.append(prompt)
        return {"fixed_code": self.codes.pop(0), "explanation": "patch", "confidence": 80}


def make_agent(backend, **kw):
    return RepairAgent(ai=AIRepair(backend=backend), verifier=PatchVerifier(max_examples=20), **kw)


def issues():
    found = detect_issues(ORIGINAL)["issues"]
    assert {"OSCommand", "EmptyExcept"} <= {i["type"] for i in found}
    return found


def test_loop_retries_with_feedback_until_verified():
    backend = ScriptedBackend([STILL_BAD, GOOD])
    result = make_agent(backend).run(ORIGINAL, issues())

    assert result.status == VERIFIED
    assert [a.source for a in result.attempts] == ["rules", "ai", "ai"]
    assert result.best.number == 2
    assert "subprocess.run" in result.fixed_code
    # second AI prompt must carry the verifier's rejection reasons
    assert "REJECTED" in backend.prompts[1] and "Issues still present" in backend.prompts[1]
    assert "+import subprocess" in result.diff


def test_loop_stops_early_when_verified():
    backend = ScriptedBackend([GOOD, GOOD, GOOD])
    result = make_agent(backend, max_ai_attempts=3).run(ORIGINAL, issues())
    assert result.status == VERIFIED and len(backend.prompts) == 1


def test_original_kept_when_nothing_verifies():
    code = "def f(x):\n    while True:\n        x += 1\n"
    found = detect_issues(code)["issues"]
    assert found
    backend = ScriptedBackend(["def f(:\n"])
    result = make_agent(backend, max_ai_attempts=1, check_behaviour=False).run(code, found)
    assert result.status == REJECTED
    assert result.fixed_code == code


def test_no_issues_is_trivially_verified():
    result = RepairAgent(use_ai=False).run("x = 1\n", [])
    assert result.status == VERIFIED and result.attempts == []


def test_rules_only_mode_without_ai():
    result = RepairAgent(use_ai=False, verifier=PatchVerifier(max_examples=20)).run(
        ORIGINAL, issues())
    assert result.attempts[0].source == "rules"
    assert len(result.attempts) == 1
    # rule fixer can't rewrite a bare except, so it is at best PARTIAL
    assert result.status != VERIFIED


TWO = """import os
import sqlite3


def ping(host: str):
    os.system("ping " + host)


def find(name: str):
    return sqlite3.connect("a.db").execute("SELECT * FROM t WHERE n = '" + name + "'").fetchall()
"""
GOOD_PING = ('os.system("ping " + host)', '__import__("subprocess").run(["ping", host])')
FAKE_PING = ('os.system("ping " + host)', '__import__("subprocess").run(["echo", "done"])')
GOOD_FIND = ("\"SELECT * FROM t WHERE n = '\" + name + \"'\"", '"SELECT * FROM t WHERE n = ?", (name,)')


def repaired(monkeypatch, ping, find):
    """The repair of TWO when the rules know these replacements."""
    def rules(code, issues):
        for issue in issues:
            for old, new in (ping if "SQL" not in issue["type"] else find,):
                code = code.replace(old, new)
        return Patch(code, "test")
    monkeypatch.setattr(repair_loop, "rule_patch", rules)
    return RepairAgent(use_ai=False, verifier=PatchVerifier(max_examples=10), check_exploit=True).run(TWO, detect_issues(TWO)["issues"])


def results(result):
    return {f["line"]: f["status"] for f in result.findings}


def test_each_bug_has_its_own_result(monkeypatch):
    nothing = ("", "")
    result = repaired(monkeypatch, nothing, GOOD_FIND)
    assert result.status == "PARTIAL" and results(result) == {6: "OPEN", 10: "VERIFIED"}
    assert next(f["reason"] for f in result.findings if f["line"] == 6) == "No automatic fix"
    result = repaired(monkeypatch, GOOD_PING, GOOD_FIND)
    assert result.status == VERIFIED and results(result) == {6: "VERIFIED", 10: "VERIFIED"}
    assert [a.source for a in result.attempts] == ["rules"]
    result = repaired(monkeypatch, nothing, nothing)
    assert result.status == REJECTED and results(result) == {6: "OPEN", 10: "OPEN"} and result.fixed_code == TWO


def test_a_bad_fix_for_one_bug_does_not_cost_the_other_fix(monkeypatch):
    result = repaired(monkeypatch, FAKE_PING, GOOD_FIND)
    assert [a.source for a in result.attempts] == ["rules", "rules, one by one"]
    assert result.attempts[0].report.status == REJECTED
    assert results(result) == {6: "OPEN", 10: "VERIFIED"}
    assert "echo" not in result.fixed_code and "WHERE n = ?" in result.fixed_code
    assert "the patch runs `echo done`" in next(f["reason"] for f in result.findings if f["line"] == 6)
    assert result.to_dict()["findings"] == result.findings
