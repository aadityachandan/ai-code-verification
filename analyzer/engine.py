"""Single entry point for running every static detector on a piece of code."""

import ast
from typing import Optional

from detectors.bug_detector import BugDetector
from detectors.security_detector import CWE as SECURITY_CWE
from detectors.security_detector import SecurityDetector

CWE = {
    **SECURITY_CWE,
    "DivisionByZero": "CWE-369",
    "InfiniteLoop": "CWE-835",
    "IndexOutOfBounds": "CWE-129",
    "NoneComparison": "CWE-595",
}


def detect_issues(code: str) -> Optional[dict]:
    """Return {"issues": [...], "flow_edges": [...]} or None if the code does not parse."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return None

    bugs = BugDetector()
    bugs.visit(tree)

    security = SecurityDetector()
    security.visit(tree)

    issues = bugs.bugs + security.issues
    for issue in issues:
        issue.setdefault("cwe", CWE.get(issue["type"]))
    return {"issues": issues, "flow_edges": security.flow_edges}
