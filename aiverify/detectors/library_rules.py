"""Rules for library functions the scanner does not know, labelled by a language model
(the idea of IRIS, ICLR 2025) and saved, so scanning itself never needs one.

    {"fabric.Connection.run": {"kind": "sink", "category": "command_injection", "arg": 0, "name": "command"},
     "pika.spec.Basic.Deliver.body": {"kind": "source"}}

A rule can only ADD findings: it marks attacker input or a dangerous argument. "This function
makes data safe" is not accepted, because one wrong label would silently hide real bugs.
Functions the scanner models by hand keep their hand-written rule.

The bundled library_rules.json was labelled by Gemini from the libraries used in the development
CVEs (names only) and then reviewed by hand.
"""

from __future__ import annotations

import ast
import json
import os
import re
from typing import Optional

BUNDLED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "library_rules.json")
# category -> (finding when attacker-controlled, finding when the origin is unknown)
CATEGORIES = {
    "command_injection": ("CommandInjection", "OSCommand"),
    "code_injection": ("EvalTainted", "EvalUsage"),
    "sql_injection": ("SQLInjection", "SQLInjectionRisk"),
    "path_traversal": ("PathTraversal", "PathTraversalRisk"),
    "deserialization": ("UnsafeDeserialization", "UnsafeDeserializationRisk"),
    "ssrf": ("SSRF", "SSRF"),
    "template_injection": ("TemplateInjection", "TemplateInjectionRisk"),
    "xss": ("XSS", "XSSRisk"),
}
# Often called with values nobody has checked, so only proven attacker input is reported.
TAINTED_ONLY = {"ssrf", "path_traversal"}
NAME = re.compile(r"^[A-Za-z_]\w*(?:\(\))?(?:\.[A-Za-z_]\w*(?:\(\))?)+$")
_rules: Optional[dict] = None


def validate(raw) -> dict:
    """Keep only well-formed rules; the file may be written by a model or by hand."""
    out = {}
    for name, rule in (raw.items() if isinstance(raw, dict) else ()):
        if not isinstance(name, str) or not NAME.match(name) or not isinstance(rule, dict):
            continue
        if rule.get("kind") == "source":
            out[name] = {"kind": "source"}
        elif rule.get("kind") == "sink" and rule.get("category") in CATEGORIES:
            arg, kw = rule.get("arg", 0), rule.get("name")
            if type(arg) is int and 0 <= arg < 20 and (kw is None or isinstance(kw, str) and kw.isidentifier()):
                out[name] = {"kind": "sink", "category": rule["category"], "arg": arg, "name": kw}
                if rule.get("tainted_only") is True:  # report proven attacker input only
                    out[name]["tainted_only"] = True
    return out


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return validate(json.load(f))


def rules() -> dict:
    """The bundled rules plus those of the file in AIVERIFY_RULES."""
    global _rules
    if _rules is None:
        _rules = load(BUNDLED) if os.path.exists(BUNDLED) else {}
        if os.getenv("AIVERIFY_RULES"):
            _rules.update(load(os.environ["AIVERIFY_RULES"]))
    return _rules


def set_rules(extra: Optional[dict]) -> None:
    """Use `extra` on top of the bundled rules; None goes back to the default."""
    global _rules
    _rules = None
    if extra is not None:
        _rules = {**rules(), **validate(extra)}


def library_calls(tree: ast.AST) -> dict[int, str]:
    """id(call) -> qualified name, for calls into imported modules, also through objects:
    `c = fabric.Connection(h); c.run(x)` is "fabric.Connection().run"."""
    names: dict[str, str] = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                names[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
            for a in n.names:
                names[a.asname or a.name] = f"{n.module}.{a.name}"

    def qualified(node, depth=0) -> Optional[str]:
        if depth > 6:
            return None
        if isinstance(node, ast.Await):
            return qualified(node.value, depth + 1)
        if isinstance(node, ast.Name):
            return names.get(node.id)
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id == "self":
                return names.get(f"self.{node.attr}")
            base = qualified(node.value, depth + 1)
            return base and f"{base}.{node.attr}"
        if isinstance(node, ast.Call):
            base = qualified(node.func, depth + 1)
            return base and f"{base}()"
        return None

    # Variables holding a library object. A name given two different kinds of value is dropped.
    for _ in range(2):
        found: dict[str, set] = {}
        for n in ast.walk(tree):
            if isinstance(n, ast.Assign):
                pairs = [(t, n.value) for t in n.targets]
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                pairs = [(i.optional_vars, i.context_expr) for i in n.items if i.optional_vars is not None]
            else:
                continue
            for target, value in pairs:
                key = target.id if isinstance(target, ast.Name) else (
                    f"self.{target.attr}" if isinstance(target, ast.Attribute)
                    and isinstance(target.value, ast.Name) and target.value.id == "self" else None)
                if key:
                    q = qualified(value) if isinstance(value, (ast.Call, ast.Await)) else None
                    if not (isinstance(value, ast.Constant) and value.value is None):
                        found.setdefault(key, set()).add(q)
        for key, values in found.items():
            if len(values) == 1 and None not in values and key not in names:
                names[key] = values.pop()
    return {id(n): q for n in ast.walk(tree) if isinstance(n, ast.Call) and (q := qualified(n.func)) and "." in q}
