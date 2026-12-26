"""aiverify inside a web page: https://aadityachandan.github.io/ai-code-verification/try/

The page loads this package into Pyodide (Python compiled to WebAssembly) and calls the functions
below. Everything happens in the visitor's browser; no code is sent anywhere. Scanning and repair
need only the standard library. Z3 and Hypothesis are not available there, so the page rules out
nothing by proof and does not compare the behaviour of a fix.
"""

from __future__ import annotations

import difflib
import json
import sys

from aiverify.analyzer.engine import detect_issues
from aiverify.repair.patch import rule_patch
from aiverify.triage.exploitability import CodeContext
from aiverify.triage.pipeline import triage_one
from aiverify.verifier.exploit import CATEGORY, confirm
from aiverify.verifier.patch_verifier import PatchVerifier

RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def cut_off() -> None:
    """The code of a visitor may run (the replay does that), so take away its way to the page."""
    for name in ("js", "pyodide_js", "pyodide.http", "pyodide.ffi", "pyodide.code"):
        sys.modules[name] = None  # importing it raises ImportError


def _findings(code: str) -> list[dict] | None:
    analysis = detect_issues(code)
    if analysis is None:
        return None
    ctx, out = CodeContext(code), []
    for issue in analysis["issues"]:
        out.append((issue, triage_one(code, issue, ctx, analysis["flow_edges"], None)))
    return [{**t, "issue": i} for i, t in sorted(out, key=lambda x: (RANK.get(x[0]["severity"], 9), x[0]["line"]))]


def scan(code: str) -> str:
    findings = _findings(code)
    if findings is None:
        return json.dumps({"error": "This is not valid Python code."})
    return json.dumps({"findings": [{
        "type": f["issue"]["type"], "severity": f["issue"]["severity"].lower(), "line": f["issue"]["line"],
        "message": f["issue"]["message"], "cwe": f["issue"].get("cwe"),
        "path": f["exploitability"]["attack_path"], "why": f["explanation"]["text"],
        "provable": f["issue"]["type"] in CATEGORY,
    } for f in findings]})


def prove(code: str, index: int) -> str:
    """Replay an attack against one finding. The dangerous call is replaced by a recorder."""
    issue = _findings(code)[index]["issue"]
    return json.dumps(confirm(code, [issue])[0].to_dict())


def fix(code: str, index: int) -> str:
    """Fix one finding with the rules, scan the result and attack it with every variation."""
    findings = [f["issue"] for f in _findings(code)]
    issue = findings[index]
    patched = rule_patch(code, [issue]).code
    if patched.strip() == code.strip():
        return json.dumps({"status": "NO_RULE"})
    report = PatchVerifier().verify(code, patched, findings, targets=[issue], check_behaviour=False, check_exploit=True)
    diff = list(difflib.unified_diff(code.splitlines(), patched.splitlines(), lineterm="", n=2))[2:]
    return json.dumps({"status": report.status, "code": patched, "diff": diff,
                       "checks": [{"name": s.name, "status": s.status, "message": s.message,
                                   "attacks": s.details.get("attacks")} for s in report.stages if s.name != "behaviour"]})
