"""Facts about a finding, as numbers, for the ranking models."""

from __future__ import annotations

import ast
import re

CLASSES = {
    "command": ("CommandInjection", "OSCommand"), "argument": ("ArgumentInjection",), "sql": ("SQLInjection", "SQLInjectionRisk"),
    "path": ("PathTraversal", "PathTraversalRisk"), "tar": ("TarSlip",), "code": ("EvalTainted", "EvalUsage", "ExecTainted", "ExecUsage"),
    "data": ("UnsafeDeserialization", "UnsafeDeserializationRisk"), "web": ("XSS", "XSSRisk", "TemplateInjection", "TemplateInjectionRisk", "OpenRedirect"),
    "ssrf": ("SSRF",), "secret": ("HardcodedSecret", "MongoURI"), "xml": ("XXE", "XXERisk"),
}
SOURCES = {"request": r"request|URL parameter|get_json|get_data", "network": r"recv|socket", "operator": r"argv|stdin|input\(", "model": r"AI "}
CARE = re.compile(r"escap|quot|saniti|valid|safe|allow|check|normali|abspath|realpath|basename", re.I)
PLACES = {"tooling": r"(?:^|/)(?:scripts?|tools?|contrib|setup|build|ci|dev|bin|benchmarks?|docs?|examples?|migrations?)(?:/|\.|_)",
          "command_line": r"cli|command|main", "server": r"server|api|view|route|handler|controller|endpoint|web|http"}


class Context:
    """What can be read off a file once, for all of its findings."""

    def __init__(self, code: str, path: str, findings: int):
        self.path, self.findings = path.replace("\\", "/").lower(), findings
        self.lines = code.splitlines()
        try:
            tree = ast.parse(code)
        except (SyntaxError, ValueError):
            tree = ast.Module(body=[], type_ignores=[])
        self.functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        self.calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]

    def around(self, line: int):
        inside = [f for f in self.functions if f.lineno <= line <= f.end_lineno]
        return min(inside, key=lambda f: f.end_lineno - f.lineno) if inside else None


def features(issue: dict, ctx: Context) -> dict[str, float]:
    kind, taint, line = issue["type"], issue.get("taint"), issue.get("line") or 0
    function = ctx.around(line)
    text = "\n".join(ctx.lines[function.lineno - 1:function.end_lineno]) if function else ""
    sources = " ".join(issue.get("sources") or [])
    arguments = [a for c in ctx.calls if c.lineno == line for a in c.args[:1]]
    out = {f"class_{name}": float(kind in kinds) for name, kinds in CLASSES.items()}
    out.update({f"source_{name}": float(bool(re.search(pattern, sources))) for name, pattern in SOURCES.items()})
    out.update({f"place_{name}": float(bool(re.search(pattern, ctx.path))) for name, pattern in PLACES.items()})
    out.update({
        "tainted": float(taint == "tainted"), "origin_unknown": float(taint == "unknown"), "only_a_note": float(taint == "clean"),
        "critical": float(issue.get("severity") == "CRITICAL"), "medium": float(issue.get("severity") == "MEDIUM"),
        "many_in_file": min(ctx.findings, 20) / 20, "at_module_level": float(function is None),
        "private_function": float(bool(function) and function.name.startswith("_")),
        "long_function": min(len(text.splitlines()), 200) / 200,
        "parameters": min(len(function.args.args), 8) / 8 if function else 0.0,
        "decorated": float(bool(function) and bool(function.decorator_list)),
        "care_in_function": float(bool(CARE.search(text))),
        "text_built_here": float(any(isinstance(a, (ast.JoinedStr, ast.BinOp)) for a in arguments)),
        "plain_name": float(any(isinstance(a, ast.Name) for a in arguments)),
        "attribute": float(any(isinstance(a, ast.Attribute) for a in arguments)),
        "shell": float("shell=True" in text), "loop_or_try": float(bool(re.search(r"^\s*(?:for|while|try)\b", text, re.M))),
    })
    return out
