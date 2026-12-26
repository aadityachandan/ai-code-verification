"""Classes and the attacker data stored in object attributes."""

from __future__ import annotations

import ast
from typing import Optional

from aiverify.detectors.taint.knowledge import TAINTED
from aiverify.detectors.taint.model import ClassInfo, FunctionInfo
from aiverify.detectors.taint.syntax import dotted, walk


class Objects:
    def resolve_class(self, name: str) -> Optional[ClassInfo]:
        """A class of this file or, in a project, one imported from another module."""
        if name in self.classes:
            return self.classes[name]
        if self.project is None:
            return None
        head, _, rest = name.partition(".")
        base = self._from_imports.get(head) or self._module_aliases.get(head) or head
        return self.project.lookup_class(f"{base}.{rest}" if rest else base)

    def _type_of(self, node) -> Optional[ClassInfo]:
        """The class of the object `node` evaluates to, when it is one we have the source of."""
        if isinstance(node, ast.Name):
            if node.id in ("self", "cls") and self._fn_stack and self._fn_stack[-1].cls:
                return self._fn_stack[-1].cls
            return self._types.get(node.id)
        if isinstance(node, ast.Call):
            name = dotted(node.func)
            if name == "super" and self._fn_stack and self._fn_stack[-1].cls:
                return next((b for b in list(self._fn_stack[-1].cls.mro())[1:]), None)
            return self.resolve_class(name) if name else None
        if isinstance(node, ast.Attribute):
            owner = self._type_of(node.value)
            return owner.type_of(node.attr) if owner else None
        if isinstance(node, ast.Await):
            return self._type_of(node.value)
        return None

    def _method_target(self, node: ast.Call) -> Optional[FunctionInfo]:
        """The method (or constructor) of a known class that `node` calls."""
        if isinstance(node.func, ast.Attribute):
            owner = self._type_of(node.func.value)
            if owner is None:  # Class.method(...)
                name = dotted(node.func.value)
                owner = self.resolve_class(name) if name else None
            if owner is not None:
                m = owner.method(node.func.attr)
                if m is not None:
                    return m
        name = dotted(node.func)
        cls = self.resolve_class(name) if name else None
        return cls.method("__init__") if cls else None

    def _store_attr(self, target: ast.Attribute, value, rhs, env):
        """self.x = value, or obj.x = value for an object of a known class."""
        owner = self._type_of(target.value)
        base = dotted(target.value)
        if base:
            env[f"{base}.{target.attr}"] = value
        if owner is None:
            return False
        if rhs is not None:
            kind = self._type_of(rhs)
            if kind is not None:
                owner.types.setdefault(target.attr, kind)
        if value == TAINTED:
            had = owner.attrs.setdefault(target.attr, set())
            new = (self._expr_sources(rhs) if rhs is not None else set()) or {f"{owner.name}.{target.attr}"}
            if not new <= had or not had:
                had |= new
                self.new_attrs = True
            if rhs is not None:
                for n in walk(rhs):
                    if isinstance(n, ast.Name) and env.get(n.id) == TAINTED:
                        self._edge(n.id, f"{owner.name}.{target.attr}", "attribute")
                    label = self._source_label(n)
                    if label:
                        self._edge(label, f"{owner.name}.{target.attr}", "source")
        return True

    @staticmethod
    def _collect_param_attrs(tree) -> set[str]:
        """Attributes set straight from a method parameter (`self.command = command`). They
        are read in other methods, where `self` alone says nothing about their origin."""
        attrs = set()
        for cls in walk(tree):
            if not isinstance(cls, ast.ClassDef):
                continue
            for fn in cls.body:
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                params = {a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
                          if a.arg not in ("self", "cls") and not (
                              isinstance(a.annotation, ast.Name)
                              and a.annotation.id in ("int", "float", "bool"))}
                for s in walk(fn):
                    if isinstance(s, (ast.Assign, ast.AnnAssign)) and isinstance(s.value, ast.Name) \
                            and s.value.id in params:
                        for t in s.targets if isinstance(s, ast.Assign) else [s.target]:
                            if isinstance(t, ast.Attribute) and dotted(t.value) == "self":
                                attrs.add(t.attr)
        return attrs
