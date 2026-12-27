"""Is the patched program still the same program?

A fix can pass every security check by doing less: without the web page there is no cross-site scripting. A
language model that is rewarded for passing the checks finds such ways by itself. So a patch must keep
what the program offers and reads, and may only use names and modules that exist.
"""

from __future__ import annotations

import ast
import builtins
import re
import sys
from collections import Counter

# Outside the standard library, a fix may only add packages that exist for this purpose.
MAY_BE_ADDED = {"markupsafe", "defusedxml", "werkzeug", "flask", "django", "jinja2", "yaml", "sqlalchemy", "psycopg2", "nh3", "bleach"}
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
REQUEST = {"args", "form", "values", "json", "data", "files", "cookies", "headers", "GET", "POST", "FILES", "COOKIES", "META", "body",
           "query_params", "path_params", "match_info", "get_json", "get_data"}


def _imports(tree) -> set[str]:
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            out |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom) and not n.level:
            out.add((n.module or "").split(".")[0])
    return out


def _offers(tree) -> dict[str, tuple]:
    """Functions, methods and classes with their parameters and decorators."""
    out = {}

    def visit(body, prefix):
        for n in body:
            if isinstance(n, FUNCTIONS):
                a = n.args
                out[prefix + n.name] = tuple(p.arg for p in a.posonlyargs + a.args), tuple(ast.unparse(d) for d in n.decorator_list)
            elif isinstance(n, ast.ClassDef):
                out[prefix + n.name] = (), tuple(ast.unparse(d) for d in n.decorator_list)
                visit(n.body, f"{prefix}{n.name}.")
            elif isinstance(n, (ast.If, ast.Try)):
                visit(n.body, prefix)
    visit(tree.body, "")
    return out


def _constants(tree) -> set[str]:
    """SETTINGS = ... at the top of the file: other files import them."""
    targets = [t for n in tree.body if isinstance(n, (ast.Assign, ast.AnnAssign))
               for t in (n.targets if isinstance(n, ast.Assign) else [n.target])]
    return {t.id for t in targets if isinstance(t, ast.Name) and t.id.isupper()}


def _reads(tree) -> Counter:
    """The kinds of input the program takes."""
    out = Counter()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "input":
            out["input()"] += 1
        elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and (n.value.id, n.attr) in (("sys", "argv"), ("sys", "stdin")):
            out[f"sys.{n.attr}"] += 1
        elif isinstance(n, ast.Attribute) and n.attr in REQUEST and "request" in ast.unparse(n.value).split("."):
            out["the request"] += 1
    return out


def _unknown_names(tree) -> set[str]:
    """Names that are read but never defined anywhere in the file."""
    known, star = set(dir(builtins)) | {"__file__", "__name__", "__doc__"}, False
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load):
            known.add(n.id)
        elif isinstance(n, (*FUNCTIONS, ast.ClassDef)):
            known.add(n.name)
        elif isinstance(n, ast.arg):
            known.add(n.arg)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            star |= any(a.name == "*" for a in n.names)
            known |= {(a.asname or a.name).split(".")[0] for a in n.names}
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            known |= set(n.names)
        else:
            known |= {v for v in (getattr(n, "name", None), getattr(n, "rest", None)) if isinstance(v, str)}
    return set() if star else {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} - known


def _forgotten_values(tree) -> int:
    """Queries with a ? for which no value is passed."""
    count = 0
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and len(n.args) + len(n.keywords) <= 2 and isinstance(n.func, ast.Attribute) and n.args \
                and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
            alone = len(n.args) == 1 and not n.keywords if n.func.attr == "execute" else \
                n.func.attr in ("read_sql", "read_sql_query") and not any(k.arg == "params" for k in n.keywords)
            count += bool(alone and "?" in re.sub(r"'[^']*'|\"[^\"]*\"", "", n.args[0].value))
    return count


def differences(original: str, patched: str) -> list[str]:
    """What the patch took away or made up; empty when it is still the same program."""
    old, new = ast.parse(original), ast.parse(patched)
    out = []
    before, after = _offers(old), _offers(new)
    for name, (params, decorators) in before.items():
        if name not in after:
            out.append(f"{name} is gone")
        elif after[name][0][:len(params)] != params:
            out.append(f"the parameters of {name} changed")
        elif Counter(decorators) - Counter(after[name][1]):
            out.append(f"{name} lost a decorator")
    out += [f"{name} is gone" for name in sorted(_constants(old) - _constants(new))]
    now = _reads(new)
    out += [f"it no longer reads {kind}" for kind in _reads(old) if not now[kind]]
    if _forgotten_values(new) > _forgotten_values(old):
        out.append("a query has a ? but gets no value for it")
    invented = _imports(new) - _imports(old) - set(sys.stdlib_module_names) - MAY_BE_ADDED - {"", "__future__"}
    out += [f"it imports {name}, which the program did not use before" for name in sorted(invented)]
    out += [f"{name} is not defined" for name in sorted(_unknown_names(new) - _unknown_names(old))]
    return out
