"""Conditions that validate a value, such as `if name not in ALLOWED: raise`."""

from __future__ import annotations

import ast

from aiverify.detectors.taint.knowledge import DERIVING_CALLS, GUARD_METHODS, HOST_ATTRS, NAMED_CHECK, SAFE_URL_CHECKS, SCHEME_ONLY
from aiverify.detectors.taint.syntax import dotted, walk


class Guards:
    @staticmethod
    def _derivation(node) -> set:
        """Names a path or URL expression is built from, or an empty set."""
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):  # BASE / name
            return {n.id for n in walk(node) if isinstance(n, ast.Name)}
        if isinstance(node, ast.Call):
            short = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if short in DERIVING_CALLS:
                called = {id(n) for c in walk(node) if isinstance(c, ast.Call)
                          and isinstance(c.func, ast.Name) for n in [c.func]}
                return {n.id for n in walk(node) if isinstance(n, ast.Name) and id(n) not in called}
        return set()

    def _origins(self, names) -> set:
        """`names` plus everything they were derived from."""
        out, todo = set(), list(names)
        while todo:
            n = todo.pop()
            if n not in out:
                out.add(n)
                todo += self._derived.get(n, ())
        return out

    def _host_of(self, node) -> set:
        """Names whose URL host `node` is: urlparse(u).hostname, parts.netloc."""
        while isinstance(node, ast.BoolOp):  # (urlparse(u).hostname or "")
            node = node.values[0]
        if isinstance(node, ast.Attribute) and node.attr in HOST_ATTRS:
            if isinstance(node.value, ast.Name):
                return {node.value.id} if node.value.id in self._derived else set()
            return self._derivation(node.value)
        return set()

    def _guards(self, test):
        """Return (names CLEAN when test is true, names CLEAN when test is false)."""
        pos, neg = self._direct_guards(test)
        return self._origins(pos), self._origins(neg)

    def _direct_guards(self, test):
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            pos, neg = self._guards(test.operand)
            return neg, pos
        if isinstance(test, ast.BoolOp):
            parts = [self._guards(v) for v in test.values]
            if isinstance(test.op, ast.And):
                return set().union(*(p for p, _ in parts)), set()
            return set(), set().union(*(n for _, n in parts))
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            op, left, right = test.ops[0], test.left, test.comparators[0]
            host = self._host_of(left)
            if host and isinstance(op, (ast.In, ast.Eq)):
                return host, set()
            if host and isinstance(op, (ast.NotIn, ast.NotEq)) and not (
                    isinstance(right, ast.Constant) and not right.value):
                return set(), host
            for side in (left, right):  # os.path.commonpath([base, full]) == base
                if isinstance(side, ast.Call) and (dotted(side.func) or "").split(".")[-1] == "commonpath":
                    names = {n.id for a in side.args for n in walk(a) if isinstance(n, ast.Name)}
                    if isinstance(op, ast.Eq):
                        return names, set()
                    if isinstance(op, ast.NotEq):
                        return set(), names
            if isinstance(right, ast.Attribute) and right.attr == "parents" and (
                    isinstance(right.value, ast.Name) and right.value.id in self._resolved
                    or any(isinstance(n, ast.Attribute) and n.attr in ("resolve", "realpath") for n in walk(right))):
                names = {right.value.id} if isinstance(right.value, ast.Name) else self._derivation(right.value)  # base in (base / name).resolve().parents
                return (names, set()) if isinstance(op, ast.In) else (set(), names if isinstance(op, ast.NotIn) else set())
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.left, ast.Name):
            op = test.ops[0]
            if isinstance(op, ast.In):
                return {test.left.id}, set()
            if isinstance(op, ast.NotIn):
                return set(), {test.left.id}
            if isinstance(op, ast.Eq) and isinstance(test.comparators[0], ast.Constant):
                return {test.left.id}, set()
        if isinstance(test, ast.Call):
            func = test.func
            if isinstance(func, ast.Attribute) and func.attr == "is_relative_to":
                if isinstance(func.value, ast.Name):
                    return {func.value.id}, set()
                return self._derivation(func.value), set()
            checked = test.args[0] if test.args else next((k.value for k in test.keywords if k.arg in ("url", "path")), None)
            called = (dotted(func) or "").split(".")[-1]
            if isinstance(checked, ast.Name) and (called in SAFE_URL_CHECKS or NAMED_CHECK.match(called)):
                return {checked.id}, set()  # if is_safe_path(name): ...
            if isinstance(checked, (ast.Call, ast.Subscript, ast.Attribute)) and (called in SAFE_URL_CHECKS or NAMED_CHECK.match(called)):
                self._checked = True
                return {"\0" + ast.dump(checked)}, set()
            if isinstance(func, ast.Attribute) and func.attr in GUARD_METHODS:
                texts = [n.value for a in test.args for n in walk(a) if isinstance(n, ast.Constant)]
                if func.attr == "startswith" and texts and all(isinstance(t, str) and SCHEME_ONLY.match(t) for t in texts):
                    return set(), set()
                if isinstance(func.value, ast.Name) and func.attr not in ("match", "fullmatch"):
                    if func.attr == "startswith" and any(
                            isinstance(n, ast.Constant) and n.value == "/" for a in test.args for n in walk(a)):
                        self._slash_checked.add(func.value.id)
                    return {func.value.id}, set()
                if func.attr in ("match", "fullmatch") and len(test.args) >= 2 \
                        and isinstance(test.args[1], ast.Name):
                    return {test.args[1].id}, set()
            if isinstance(func, ast.Name) and func.id == "isinstance" and test.args \
                    and isinstance(test.args[0], ast.Name):
                return {test.args[0].id}, set()
        return set(), set()
