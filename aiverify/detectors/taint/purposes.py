"""Values that are safe for one purpose only.

`safe_join(ROOT, name)` cannot leave ROOT, so it is safe as a path. What is inside that file, or the same text in a
shell command, is another matter. The marks are kept next to the taint of a variable, under the name and the purpose.
"""

from __future__ import annotations

import ast

from aiverify.detectors.taint.knowledge import CLEAN, HOST, PATH, SAFE_FOR, SAFE_PATH_METHODS, SITE, TAINTED
from aiverify.detectors.taint.syntax import dotted


class Purposes:
    def _safe_for(self, purpose, node, env) -> bool:
        if node is None or isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.Name) and node.id + purpose in env:
            return env[node.id + purpose] == CLEAN
        if isinstance(node, ast.BoolOp):
            return all(self._safe_for(purpose, v, env) for v in node.values)
        if isinstance(node, ast.IfExp):
            return self._safe_for(purpose, node.body, env) and self._safe_for(purpose, node.orelse, env)
        if isinstance(node, (ast.Await, ast.NamedExpr)):
            return self._safe_for(purpose, node.value, env)
        if isinstance(node, ast.Call):
            short = (node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", ""))
            if SAFE_FOR[purpose].match(short) or purpose == PATH and dotted(node.func) in SAFE_PATH_METHODS:
                return True
            if purpose == HOST and dotted(node.func) in self._address_checkers:
                return True
            if id(node) in self._call_safe:
                return purpose in self._call_safe[id(node)]
        if self._eval(node, env) != TAINTED:
            return True
        if purpose in (HOST, SITE):
            return self._url_host(node, env, TAINTED, purpose) != TAINTED
        if purpose == PATH:  # safe_join(ROOT, name) + ".bak"
            parts = node.values if isinstance(node, ast.JoinedStr) else \
                [node.left, node.right] if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) else []
            return bool(parts) and self._safe_for(purpose, parts[0], env) and all(self._eval(p, env) != TAINTED for p in parts[1:])
        return False

    def _unless_safe(self, purpose, node, env, value) -> int:
        return CLEAN if value == TAINTED and self._safe_for(purpose, node, env) else value
