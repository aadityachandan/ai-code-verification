"""The classes and functions found in a file."""

from __future__ import annotations

import ast
import re
from typing import Optional

from aiverify.detectors.taint.knowledge import CLEAN, ROUTE_DECORATORS, SCALAR_TYPES, TAINTED, UNKNOWN
from aiverify.detectors.taint.syntax import annotation_name, decorator_name, dotted


class ClassInfo:
    def __init__(self, node: ast.ClassDef, detector):
        self.node = node
        self.name = node.name
        self.detector = detector
        self.bases = [b for b in (dotted(x) for x in node.bases) if b]
        self.methods = {n.name: FunctionInfo(n, self) for n in node.body
                        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        self.attrs: dict[str, set] = {}   # attribute that attacker data was stored in -> its sources
        self.types: dict[str, ClassInfo] = {}  # attribute -> class of the object stored in it

    def mro(self, seen=None):
        """This class, then its bases as far as they can be resolved (depth first)."""
        seen = seen if seen is not None else set()
        if id(self) in seen:
            return
        seen.add(id(self))
        yield self
        for b in self.bases:
            base = self.detector.resolve_class(b)
            if base is not None:
                yield from base.mro(seen)

    def method(self, name) -> "Optional[FunctionInfo]":
        return next((c.methods[name] for c in self.mro() if name in c.methods), None)

    def sources_of(self, attr) -> set:
        return set().union(*(c.attrs.get(attr, ()) for c in self.mro()))

    def type_of(self, attr) -> "Optional[ClassInfo]":
        return next((c.types[attr] for c in self.mro() if attr in c.types), None)


class FunctionInfo:
    def __init__(self, node: ast.FunctionDef, cls: "Optional[ClassInfo]" = None):
        self.node = node
        self.cls = cls  # the class this is a method of
        a = node.args
        self.params = [p.arg for p in a.posonlyargs + a.args]
        self.static = any(decorator_name(d) == "staticmethod" for d in node.decorator_list)
        scalars = {p.arg for p in a.posonlyargs + a.args if annotation_name(p.annotation) in SCALAR_TYPES}
        for d in node.decorator_list:  # @app.route("/item/<int:item_id>")
            if isinstance(d, ast.Call) and d.args and isinstance(d.args[0], ast.Constant):
                scalars |= set(re.findall(r"<(?:int|float|uuid)(?:\([^)]*\))?:(\w+)>", str(d.args[0].value)))
        self.scalars = scalars  # validated by the framework before the handler runs
        injected = zip(reversed(a.posonlyargs + a.args), reversed(a.defaults))
        self.injected = {p.arg for p, d in injected if isinstance(d, ast.Call)
                         and decorator_name(d) in ("Depends", "Security")}
        self.is_tool = False     # an AI model can call it (set by the detector)
        self.model_params = set()
        self.is_route = any(decorator_name(d) in ROUTE_DECORATORS for d in node.decorator_list)
        # Django function views: def view(request, slug): URL captures follow `request`
        self.is_view = (self.params[:1] == ["request"] or self.params[:2] == ["self", "request"]) \
            and not node.name.startswith("_") and "traceback" not in self.params  # Celery error callbacks: (request, exc, traceback)

    def entry_taint(self) -> list[int]:
        """Parameter taint when the function is analysed as an entry point."""
        out = []
        for p in self.params:
            if p in ("self", "cls", "request", "req"):
                out.append(CLEAN if p in ("self", "cls") else UNKNOWN)
            elif p in self.scalars and (self.is_route or self.is_view or self.is_tool):
                out.append(CLEAN)
            elif p in self.injected:
                out.append(UNKNOWN)
            elif self.is_route or self.is_view or p in self.model_params:
                out.append(TAINTED)  # path / query parameters bound by the framework
            else:
                out.append(UNKNOWN)
        return out
