"""Requests to an address that the caller of a function chooses.

`def fetch_avatar(url): return requests.get(url).content` is harmless or a way into the internal network,
depending on who picks the address. When the code under analysis calls the function, that call decides. When nothing
in it does, the function is reported as a risk, because nobody has checked the address.
"""

from __future__ import annotations

import ast

from aiverify.detectors.taint.knowledge import HTTP_CLIENTS
from aiverify.detectors.taint.syntax import dotted

IP_CHECKS = {"is_private", "is_global", "is_loopback", "is_link_local"}
LOOKUPS = {"getaddrinfo", "gethostbyname", "gethostbyname_ex"}
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _own(fn):
    """The nodes of a function without those of the functions inside it."""
    todo = list(ast.iter_child_nodes(fn))
    while todo:
        node = todo.pop()
        yield node
        if not isinstance(node, FUNCTIONS):
            todo += ast.iter_child_nodes(node)


def passed_on(fn, node) -> str:
    """The parameter of `fn` that `node` is, exactly as the caller gave it, or ""."""
    if fn is None or not isinstance(node, ast.Name):
        return ""
    a = fn.args
    defaults = dict(zip(reversed([p.arg for p in a.posonlyargs + a.args]), reversed(a.defaults)))
    defaults.update((p.arg, d) for p, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None)
    default = defaults.get(node.id)
    if isinstance(default, ast.Constant) and default.value:
        return ""  # url="https://api.example.com": a setting
    if node.id not in [p.arg for p in a.posonlyargs + a.args + a.kwonlyargs]:
        return ""
    changed = any(isinstance(n, ast.Name) and n.id == node.id and not isinstance(n.ctx, ast.Load) for n in _own(fn))
    return "" if changed else node.id


class Fetches:
    def _prepare_fetches(self, tree):
        self._fetches: dict[int, tuple] = {}  # id(call) -> (call, function, parameter, name of the call)
        self._callers: dict[str, list] = {}  # function name -> [(calling function or None, call)]
        self._checks_ip = any(isinstance(n, ast.Attribute) and n.attr in IP_CHECKS for n in ast.walk(tree))
        # def public_url(url): looks the name up, raises for an internal address
        self._address_checkers = {fn.name for fn in ast.walk(tree) if isinstance(fn, FUNCTIONS) and any(isinstance(n, ast.Raise) for n in _own(fn))
                                  and {n.attr for n in _own(fn) if isinstance(n, ast.Attribute)} & IP_CHECKS
                                  and {getattr(n, "attr", getattr(n, "id", "")) for n in _own(fn)} & LOOKUPS}
        for fn in [None, *(n for n in ast.walk(tree) if isinstance(n, FUNCTIONS))]:
            for n in _own(fn or tree):
                if isinstance(n, ast.Call):
                    self._callers.setdefault((dotted(n.func) or getattr(n.func, "attr", "")).split(".")[-1], []).append((fn, n))
        self._http_clients = set()  # `session` in `session = requests.Session()` and `with httpx.Client() as session:`
        for n in ast.walk(tree):
            if isinstance(n, ast.arg) and self._from_imports.get(name := dotted(n.annotation) or "", name) in HTTP_CLIENTS:
                self._http_clients.add(n.arg)  # def load(session: aiohttp.ClientSession, url)
            pairs = [(t, n.value) for t in n.targets] if isinstance(n, ast.Assign) else \
                [(i.optional_vars, i.context_expr) for i in n.items] if isinstance(n, (ast.With, ast.AsyncWith)) else []
            for target, value in pairs:
                made_by = dotted(value.func) if isinstance(value, ast.Call) else None
                if made_by and target is not None and self._from_imports.get(made_by, made_by) in HTTP_CLIENTS:
                    self._http_clients.add(dotted(target))

    def _check_redirects(self, node, url, name):
        """The address was checked. But requests follows a redirect to any other one, unless each is checked too."""
        given = {k.arg: k.value for k in node.keywords}
        stop = given.get("allow_redirects")
        off = isinstance(stop, ast.Constant) and not stop.value
        if name.startswith("httpx."):
            off = not getattr(given.get("follow_redirects"), "value", False)
        if not off and "hooks" not in given and None not in given:
            self._add_issue("SSRFRisk", node, f"{name}() follows redirects, and only the first address is checked: a public page can redirect to an "
                            "internal server. Use allow_redirects=False or check every redirect", "MEDIUM",
                            taint="unknown", sources=[], sink=f"{name}() URL (line {node.lineno})")

    def _note_fetch(self, node, url, name):
        fn = self._fn_stack[-1] if self._fn_stack else None
        param = passed_on(fn and fn.node, url)
        if param and self._checks_ip:
            self._check_redirects(node, url, name)
        elif param and param not in fn.scalars:
            self._fetches[id(node)] = (node, fn.node, param, name)

    def _report_fetches(self):
        for node, fn, param, name in self._fetches.values():
            if self._open_to_callers(fn, param, set()):
                self._add_issue(
                    "SSRFRisk", node, f"{name}() fetches whatever address the caller of {fn.name}() passes as '{param}'. If a "
                    "user can choose it, it can point at an internal server: check the host first", "MEDIUM",
                    taint="unknown", sources=[], sink=f"{name}() URL (line {node.lineno})")

    def _open_to_callers(self, fn, param, seen) -> bool:
        """Is there a way to call `fn` with an address that this code never sees?"""
        if id(fn) in seen:
            return False
        seen.add(id(fn))
        detectors = self.project.detectors.values() if self.project is not None else [self]
        owner = next((c.name for d in detectors for c in d.classes.values() if fn in c.node.body), None)
        name = owner if fn.name == "__init__" and owner else fn.name
        calls = [c for d in detectors for c in d._callers.get(name, [])]
        names = [p.arg for p in fn.args.posonlyargs + fn.args.args]
        if owner and names:
            names = names[1:]
        for caller, call in calls:
            given = next((k.value for k in call.keywords if k.arg == param), None)
            if given is None and param in names and names.index(param) < len(call.args):
                given = call.args[names.index(param)]
            if passed_on(caller, given) and self._open_to_callers(caller, given.id, seen):
                return True
        return not calls
