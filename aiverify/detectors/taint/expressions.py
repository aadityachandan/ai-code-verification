"""The lattice value of an expression, including the sources of attacker data."""

from __future__ import annotations

import ast
import builtins
import re
from typing import Optional

from aiverify.detectors.ai_sources import MODEL_OUTPUT
from aiverify.detectors.taint.knowledge import (
    CLEAN, HOST, REQUEST_ATTRS, REQUEST_METHODS, SOURCE_ATTRS, SOURCE_CALLS, SOURCE_METHODS, TAINTED, UNKNOWN,
    URL_HOST_DONE,
)
from aiverify.detectors.taint.syntax import dotted


class Expressions:
    def _source_label(self, node) -> Optional[str]:
        if isinstance(node, ast.Call):
            name = dotted(node.func)
            if name in SOURCE_CALLS:
                return f"{name}()"
            if isinstance(node.func, ast.Attribute) and node.func.attr in SOURCE_METHODS:
                return f"{dotted(node.func) or node.func.attr}()"
            if isinstance(node.func, ast.Attribute) and node.func.attr in REQUEST_METHODS \
                    and self._is_request(node.func.value):
                return f"request.{node.func.attr}()"
            if self._learned.get(id(node), ("", {}))[1].get("kind") == "source":
                return f"{self._learned[id(node)][0]}()"
            if self.ai.is_reply(node):
                return f"{MODEL_OUTPUT} from {name or 'a model call'}()"
        if isinstance(node, ast.Attribute):
            name = dotted(node)
            if name and tuple(name.split(".")[:2]) in SOURCE_ATTRS:
                return ".".join(name.split(".")[:2])
            if node.attr in REQUEST_ATTRS and self._is_request(node.value):
                return f"request.{node.attr}"
        if isinstance(node, ast.Await):
            return self._source_label(node.value)
        return None

    @staticmethod
    def _is_request(node) -> bool:
        """`request`, `req`, `self.request` (class-based views)."""
        name = dotted(node) or ""
        return name in ("request", "req", "self.request", "flask.request")

    def _eval(self, node, env) -> int:
        if node is None:
            return CLEAN
        if self._checked and isinstance(node, (ast.Call, ast.Subscript, ast.Attribute)) \
                and env.get("\0" + ast.dump(node)) == CLEAN:
            return CLEAN  # if is_safe_url(request.args["next"]): redirect(request.args["next"])
        if self._source_label(node) and not isinstance(node, ast.Call):
            return TAINTED

        if isinstance(node, ast.Constant):
            return CLEAN
        if isinstance(node, ast.Name):
            if node.id in env:
                return env[node.id]
            if node.id in self.functions or hasattr(builtins, node.id) or node.id == "__file__":
                return CLEAN
            return UNKNOWN
        if isinstance(node, ast.JoinedStr):
            v = max([self._eval(v, env) for v in node.values] or [CLEAN])
            self._check_sql_build(node, v)
            return v
        if isinstance(node, ast.FormattedValue):
            return self._eval(node.value, env)
        if isinstance(node, ast.BinOp):
            v = max(self._eval(node.left, env), self._eval(node.right, env))
            if isinstance(node.op, (ast.Add, ast.Mod)):
                self._check_sql_build(node, v)
            return v
        if isinstance(node, ast.BoolOp):
            return max(self._eval(v, env) for v in node.values)
        if isinstance(node, (ast.Compare, ast.UnaryOp)) and not (
                isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd, ast.Invert))):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self._eval(child, env)
            return CLEAN  # booleans carry no attacker-controlled content
        if isinstance(node, ast.UnaryOp):
            return self._eval(node.operand, env)
        if isinstance(node, ast.IfExp):
            self._eval(node.test, env)
            pos, neg = self._guards(node.test)
            return max(self._eval(node.body, {**env, **dict.fromkeys(pos, CLEAN)}),
                       self._eval(node.orelse, {**env, **dict.fromkeys(neg, CLEAN)}))
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return max([self._eval(e, env) for e in node.elts] or [CLEAN])
        if isinstance(node, ast.Dict):
            self._check_secret_dict(node)
            vals = [self._eval(v, env) for v in node.values]
            vals += [self._eval(k, env) for k in node.keys if k is not None]
            return max(vals or [CLEAN])
        if isinstance(node, ast.Starred):
            return self._eval(node.value, env)
        if isinstance(node, (ast.Await, ast.YieldFrom)):
            return self._eval(node.value, env)
        if isinstance(node, ast.Yield):
            return self._eval(node.value, env) if node.value else CLEAN
        if isinstance(node, ast.NamedExpr):
            v = self._eval(node.value, env)
            self._bind(node.target, v, env, node.value)
            return v
        if isinstance(node, ast.Lambda):
            return CLEAN
        if isinstance(node, ast.Attribute):
            v = self._eval(node.value, env)
            base = dotted(node.value)
            if base and f"{base}.{node.attr}" in env:  # set earlier in this function
                return env[f"{base}.{node.attr}"]
            owner = self._type_of(node.value)
            if owner is not None and owner.sources_of(node.attr):
                return TAINTED
            if v == CLEAN and node.attr in self._param_attrs and dotted(node.value) == "self":
                return UNKNOWN
            return v
        if isinstance(node, ast.Subscript):
            container = self._eval(node.value, env)
            self._eval(node.slice, env)
            return container  # value from a clean lookup table stays clean
        if isinstance(node, ast.Slice):
            return max(self._eval(node.lower, env), self._eval(node.upper, env),
                       self._eval(node.step, env))
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            c_env = dict(env)
            for gen in node.generators:
                self._bind(gen.target, self._eval(gen.iter, c_env), c_env, gen.iter)
                for cond in gen.ifs:
                    self._eval(cond, c_env)
                    c_env.update(dict.fromkeys(self._guards(cond)[0], CLEAN))
            if isinstance(node, ast.DictComp):
                return max(self._eval(node.key, c_env), self._eval(node.value, c_env))
            return self._eval(node.elt, c_env)
        if isinstance(node, ast.Call):
            return self._call(node, env)
        return UNKNOWN

    def _url_host(self, node, env, value, purpose=HOST) -> int:
        """Lattice value of the part of a URL that decides which server is contacted. In
        f"{base}/users/{name}" the name is only a path: it cannot redirect the request."""
        if value != TAINTED:
            return value
        if isinstance(node, ast.Name):
            return env.get(node.id + purpose, value)
        parts = []

        def filled_in(texts, values):
            if len(texts) != len(values) + 1:
                parts.append(node)
                return
            for i, text in enumerate(texts):
                parts.append(ast.Constant(text))
                if i < len(values):
                    flatten(values[i])

        def flatten(n):
            if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
                flatten(n.left)
                flatten(n.right)
            elif isinstance(n, ast.JoinedStr):
                for v in n.values:
                    flatten(v)
            elif isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mod) and isinstance(n.left, ast.Constant) \
                    and isinstance(n.left.value, str) and set(re.findall(r"%.", n.left.value)) == {"%s"}:
                filled_in(n.left.value.split("%s"), n.right.elts if isinstance(n.right, ast.Tuple) else [n.right])
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "format" \
                    and isinstance(n.func.value, ast.Constant) and isinstance(n.func.value.value, str):
                text, named = n.func.value.value, {k.arg: k.value for k in n.keywords}
                fields = re.findall(r"\{(\w*)\}", text)
                values = [named.get(f) if f in named else n.args[int(f) if f.isdigit() else i]
                          if (int(f) if f.isdigit() else i) < len(n.args) and not (f and not f.isdigit()) else None
                          for i, f in enumerate(fields)]
                if None in values or text.count("{") != len(fields):
                    parts.append(n)
                else:
                    filled_in(re.split(r"\{\w*\}", text), values)
            else:
                parts.append(n.value if isinstance(n, ast.FormattedValue) else n)
        flatten(node)
        if len(parts) < 2 or any(p is node for p in parts):
            return value
        before = ""
        for part in parts:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                before += part.value
            elif self._eval(part, env) == TAINTED:
                if not before and self._safe_for(purpose, part, env):
                    return CLEAN  # f"{address_on_this_site}?next={text}"
                return CLEAN if URL_HOST_DONE.match(before) else TAINTED
            else:
                before += "x"
        return value
