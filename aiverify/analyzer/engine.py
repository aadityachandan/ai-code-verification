"""Single entry point for running every static detector on a piece of code."""

import ast
import os
import re
from typing import Optional

from aiverify.detectors.bug_detector import BugDetector
from aiverify.detectors.security_detector import Project, SecurityDetector
from aiverify.detectors.taint.knowledge import CWE as SECURITY_CWE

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


def _finish(code, bugs, security: SecurityDetector) -> dict:
    issues = bugs + security.issues
    for issue in issues:
        issue.setdefault("cwe", CWE.get(issue["type"]))
    rules = _suppressions(code)
    kept = []
    for issue in issues:
        rule = rules.get(issue.get("line"), False)
        if rule is False or (rule is not None and issue["type"] not in rule):
            kept.append(issue)
    return {"issues": kept, "flow_edges": security.flow_edges, "suppressed": len(issues) - len(kept),
            "ruled_out": security.ruled_out}


def module_name(path: str, root: str, root_is_package: Optional[bool] = None) -> str:
    """`root/pkg/sub/mod.py` -> "pkg.sub.mod"; `pkg/__init__.py` -> "pkg". The root
    folder's own name is kept as a prefix when it is a package, so imports written as
    `from root.mod import f` resolve too."""
    rel = os.path.relpath(path, root).replace(os.sep, "/")[:-3]
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    if root_is_package is None:
        root_is_package = os.path.isfile(os.path.join(root, "__init__.py"))
    if root_is_package:
        parts = [os.path.basename(os.path.abspath(root))] + parts
    return ".".join(parts) or os.path.basename(path)[:-3]


def detect_project(files: dict[str, str], root: str) -> dict[str, Optional[dict]]:
    """Analyse many files together so taint flows across imports between them.
    files: {path: source}. Returns {path: same shape as detect_issues(), or None}."""
    trees, names, out = {}, {}, {}
    package = os.path.isfile(os.path.join(root, "__init__.py"))
    for path, code in files.items():
        try:
            tree = ast.parse(code)
        except SyntaxError:
            out[path] = None
            continue
        name = module_name(path, root, package)
        while name in trees:  # duplicate module names in odd layouts: keep both
            name += "_"
        trees[name], names[name] = tree, path
    detectors = Project(trees).run()
    for name, det in detectors.items():
        path = names[name]
        bugs = BugDetector()
        bugs.visit(trees[name])
        out[path] = _finish(files[path], bugs.bugs, det)
    return out


def detect_issues(code: str) -> Optional[dict]:
    """Return {"issues": [...], "flow_edges": [...], "suppressed": n, "ruled_out": [...]}, or None if
    the code does not parse. "ruled_out" holds findings that Z3 proved harmless."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return None

    bugs = BugDetector()
    bugs.visit(tree)

    security = SecurityDetector()
    security.visit(tree)

    return _finish(code, bugs.bugs, security)
