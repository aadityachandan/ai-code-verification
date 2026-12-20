"""Single entry point for running every static detector on a piece of code."""

import ast
from typing import Optional

from detectors.bug_detector import BugDetector
from detectors.security_detector import SecurityDetector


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

    return {"issues": bugs.bugs + security.issues, "flow_edges": security.flow_edges}
