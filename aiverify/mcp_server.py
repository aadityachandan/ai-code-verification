"""MCP server: lets AI coding tools (Claude Code, Cursor, ...) check the code they write.

    pip install "aiverify-scanner[mcp] @ git+https://github.com/aadityachandan/ai-code-verification"
    claude mcp add aiverify -- aiverify-mcp

Tools
    scan_code    findings for a piece of code
    scan_path    findings for a file or folder inside the workspace
    suggest_fix  rule-based fix, with the checks it passed
    verify_fix   does this proposed fix really remove the vulnerabilities?

Every argument is chosen by a language model that may have read hostile text, so:
  - nothing is executed by default. With AIVERIFY_MCP_EXECUTE=1 fixes are also attacked and
    behaviour-tested, but only inside the Docker sandbox (no network, read-only).
  - scan_path only reads .py files below the workspace: AIVERIFY_MCP_ROOT, or the folder the
    server was started in. Symbolic links that lead outside are refused.
"""

from __future__ import annotations

import functools
import os

from aiverify.analyzer.engine import detect_issues, detect_project
from aiverify.cli import iter_python_files, read_file
from aiverify.repair.repair_loop import RepairAgent
from aiverify.verifier.patch_verifier import PASS, PatchVerifier

MAX_CODE = 200_000
MAX_FILES = 2_000
MAX_FINDINGS = 100
SEVERITY = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
STATIC_NOTE = ("Static checks only: the fix was not attacked or run. Start the server with "
               "AIVERIFY_MCP_EXECUTE=1 (needs Docker) for the full verification.")


def execution_enabled() -> bool:
    return os.getenv("AIVERIFY_MCP_EXECUTE", "0").strip().lower() in ("1", "true", "yes", "on")


def _finding(issue: dict, file: str | None = None) -> dict:
    out = {"type": issue["type"], "severity": issue.get("severity"), "cwe": issue.get("cwe"),
           "line": issue.get("line"), "message": issue["message"],
           "confidence": issue.get("confidence")}
    for key in ("sources", "owasp"):
        if issue.get(key):
            out[key] = issue[key]
    return {"file": file, **out} if file else out


def _ranked(findings: list[dict]) -> dict:
    findings.sort(key=lambda f: (SEVERITY.get(f["severity"], 9), f.get("file", ""), f["line"] or 0))
    out = {"total": len(findings), "findings": findings[:MAX_FINDINGS]}
    if len(findings) > MAX_FINDINGS:
        out["note"] = f"Only the {MAX_FINDINGS} most severe findings are listed."
    return out


def _analyse(code: str) -> list[dict]:
    if len(code.encode("utf-8", "replace")) > MAX_CODE:
        raise ValueError(f"Code is larger than {MAX_CODE} bytes; use scan_path for files.")
    analysis = detect_issues(code)
    if analysis is None:
        raise ValueError("The code is not valid Python (syntax error).")
    return analysis["issues"]


def _checks(report) -> list[dict]:
    return [{"check": s.name, "result": s.status, "message": s.message} for s in report.stages]


def scan_code(code: str) -> dict:
    """Find security vulnerabilities in Python code by following attacker-controlled input to
    dangerous calls. Use it on code you have just written or are about to suggest."""
    return _ranked([_finding(i) for i in _analyse(code)])


def scan_path(path: str = ".") -> dict:
    """Scan a Python file, or a folder including data flow between its files. The path is
    relative to the workspace and must stay inside it."""
    root = os.path.realpath(os.getenv("AIVERIFY_MCP_ROOT") or os.getcwd())

    def inside(p):
        real = os.path.realpath(p)
        return real == root or os.path.commonpath([root, real]) == root

    target = os.path.join(root, path)
    try:
        allowed = inside(target)
    except ValueError:  # another Windows drive
        allowed = False
    if not allowed:
        raise ValueError("Path is outside the workspace.")
    if not os.path.exists(target):
        raise ValueError("No such file or folder in the workspace.")
    files, skipped = {}, 0
    for f in iter_python_files([target]):
        if len(files) >= MAX_FILES:
            raise ValueError(f"More than {MAX_FILES} Python files; scan a subfolder.")
        try:
            if not inside(f):
                raise ValueError
            files[f] = read_file(f)
        except (OSError, ValueError):  # includes UnicodeDecodeError
            skipped += 1
    base = target if os.path.isdir(target) else os.path.dirname(target)
    findings = []
    for f, analysis in detect_project(files, base).items():
        if analysis is None:
            skipped += 1
            continue
        rel = os.path.relpath(f, root).replace(os.sep, "/")
        findings += [_finding(i, rel) for i in analysis["issues"]]
    return {"files_scanned": len(files), "files_skipped": skipped, **_ranked(findings)}


def suggest_fix(code: str) -> dict:
    """Fix the vulnerabilities in Python code with deterministic rules and report which checks
    the fix passed. Returns the original code when no rule produces an acceptable fix."""
    issues = _analyse(code)
    if not issues:
        return {"status": "NOTHING_TO_FIX", "fixed_code": code}
    run = execution_enabled()
    result = RepairAgent(use_ai=False, check_behaviour=run, check_exploit=run).run(code, issues)
    out = {"status": result.status if run else _static_status(result.best and result.best.report),
           "fixed_code": result.fixed_code, "diff": result.diff,
           "checks": _checks(result.best.report) if result.best and result.best.report else []}
    return {**out, "findings": result.findings} if run else {**out, "note": STATIC_NOTE}


def _static_status(report) -> str:
    """Never "VERIFIED" without having attacked the fix."""
    stage = report.stage("security") if report else None
    return "PASSED_STATIC_CHECKS" if stage and stage.status == PASS else "REJECTED"


def verify_fix(original_code: str, fixed_code: str) -> dict:
    """Check whether fixed_code really removes the vulnerabilities of original_code without
    adding new ones. Use it before you tell the user that a security problem is fixed."""
    issues = _analyse(original_code)
    if not issues:
        return {"status": "NOTHING_TO_VERIFY", "note": "No vulnerability was found in the original code."}
    _analyse(fixed_code)
    run = execution_enabled()
    report = PatchVerifier().verify(original_code, fixed_code, issues, check_behaviour=run,
                                    check_exploit=run)
    out = {"status": report.status if run else _static_status(report), "checks": _checks(report),
           "resolved": report.resolved, "remaining": report.remaining, "new": report.new_issues}
    return {**out, "findings": report.findings} if run else {**out, "note": STATIC_NOTE}


def create_server():
    try:
        from mcp.server.mcpserver import MCPServer
        from mcp.server.mcpserver.exceptions import ToolError
    except ImportError:  # mcp 1.x
        from mcp.server.fastmcp import FastMCP as MCPServer
        from mcp.server.fastmcp.exceptions import ToolError

    def explain(tool):
        """Our own error messages reach the model; anything unexpected stays in the server log."""
        @functools.wraps(tool)
        def call(*args, **kwargs):
            try:
                return tool(*args, **kwargs)
            except ValueError as exc:
                raise ToolError(str(exc)) from None
        return call

    if execution_enabled():
        from aiverify.verifier.sandbox import set_mode
        set_mode("docker")  # never the weaker process sandbox: the code comes from a model
    server = MCPServer("aiverify", instructions=(
        "Security scanner for Python. Scan code you write that handles outside input, and verify "
        "security fixes before calling them done. Findings are static analysis results: they can "
        "be wrong, so read the code before acting on one."))
    for tool in (scan_code, scan_path, suggest_fix, verify_fix):
        server.tool()(explain(tool))
    return server


def main():
    create_server().run()


if __name__ == "__main__":
    main()
