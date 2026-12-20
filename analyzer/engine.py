"""Single entry point for running every static detector on a piece of code."""

import ast
import re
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


# `# aiverify: ignore` silences every finding on that line;
# `# aiverify: ignore[EvalTainted, OSCommand]` silences only those types.
# Bandit's `# nosec` is honoured too.
_SUPPRESS_RE = re.compile(r"#\s*(?:aiverify:\s*ignore(?:\[([\w\s,]+)\])?|nosec\b)")


def _suppressions(code: str) -> dict[int, Optional[set]]:
    """line number -> None (suppress all) or the set of suppressed issue types."""
    out = {}
    for lineno, line in enumerate(code.splitlines(), start=1):
        m = _SUPPRESS_RE.search(line)
        if m:
            out[lineno] = {t.strip() for t in m.group(1).split(",")} if m.group(1) else None
    return out


def detect_issues(code: str) -> Optional[dict]:
    """Return {"issues": [...], "flow_edges": [...], "suppressed": n}, or None if the code
    does not parse."""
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

    rules = _suppressions(code)
    kept = []
    for issue in issues:
        rule = rules.get(issue.get("line"), False)
        if rule is False or (rule is not None and issue["type"] not in rule):
            kept.append(issue)
    return {"issues": kept, "flow_edges": security.flow_edges,
            "suppressed": len(issues) - len(kept)}
