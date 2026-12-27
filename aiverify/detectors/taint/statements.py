"""Statements in order: branches are analysed separately and joined, loops repeated."""

from __future__ import annotations

import ast

from aiverify.detectors.taint.knowledge import CLEAN, PURPOSES, TAINTED
from aiverify.detectors.taint.syntax import terminates, walk


class Statements:
    def _block(self, stmts, env):
        for stmt in stmts:
            self._stmt(stmt, env)

    def _stmt(self, s, env):
        self._current_env = env

        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for d in s.decorator_list:
                self._eval(d, env)
            if isinstance(s, ast.ClassDef):
                self._block([b for b in s.body
                             if not isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef))],
                            dict(env))
            env[s.name] = CLEAN
            return

        if isinstance(s, (ast.Import, ast.ImportFrom)):
            for a in s.names:
                env[(a.asname or a.name).split(".")[0]] = CLEAN
            self._record_import(s)
            return

        if isinstance(s, ast.Assign):
            v = self._eval(s.value, env)
            self._check_secret_assign(s.targets, s.value)
            for t in s.targets:
                self._bind(t, v, env, s.value)
                self._track_sql_name(t, s.value)
            return

        if isinstance(s, ast.AnnAssign):
            if s.value is not None:
                v = self._eval(s.value, env)
                self._check_secret_assign([s.target], s.value)
                self._bind(s.target, v, env, s.value)
            return

        if isinstance(s, ast.AugAssign):
            v = max(self._eval(s.value, env), self._eval(s.target, env))
            whole = s.value
            if isinstance(s.op, ast.Add) and isinstance(s.target, ast.Name):  # url += "?" + query
                whole = ast.copy_location(ast.BinOp(ast.copy_location(ast.Name(s.target.id, ast.Load()), s), s.op, s.value), s)
            self._bind(s.target, v, env, whole)
            if isinstance(s.target, ast.Name):
                # sql += " WHERE name = '" + name + "'"
                if isinstance(s.value, (ast.JoinedStr, ast.BinOp)):
                    self._track_sql_name(s.target, s.value)
            return

        if isinstance(s, ast.If):
            self._eval(s.test, env)
            pos, neg = self._guards(s.test)
            body_env, else_env = dict(env), dict(env)
            for name in pos:
                body_env[name] = CLEAN
            for name in neg:
                else_env[name] = CLEAN
            self._block(s.body, body_env)
            self._block(s.orelse, else_env)
            if terminates(s.body) and not s.orelse:
                env.clear(); env.update(else_env)
            elif terminates(s.body):
                env.clear(); env.update(else_env)
            elif s.orelse and terminates(s.orelse):
                env.clear(); env.update(body_env)
            else:
                self._join_into(env, body_env, else_env)
            self._current_env = env
            return

        if isinstance(s, (ast.For, ast.AsyncFor)):
            it = self._eval(s.iter, env)
            loop_env = dict(env)
            for _ in range(2):  # second pass propagates loop-carried taint
                self._bind(s.target, it, loop_env, s.iter)
                self._block(s.body, loop_env)
            self._block(s.orelse, loop_env)
            self._join_into(env, env, loop_env)
            self._current_env = env
            return

        if isinstance(s, ast.While):
            self._eval(s.test, env)
            loop_env = dict(env)
            for _ in range(2):
                self._block(s.body, loop_env)
            self._block(s.orelse, loop_env)
            self._join_into(env, env, loop_env)
            self._current_env = env
            return

        if isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                v = self._eval(item.context_expr, env)
                if item.optional_vars is not None:
                    self._bind(item.optional_vars, v, env, item.context_expr)
            self._block(s.body, env)
            return

        if isinstance(s, ast.Try) or s.__class__.__name__ == "TryStar":
            self._check_handlers(s)
            body_env = dict(env)
            self._block(s.body, body_env)
            merged = dict(body_env)
            for h in s.handlers:
                h_env = dict(env)
                self._join_into(h_env, h_env, body_env)
                if h.name:
                    h_env[h.name] = CLEAN
                self._block(h.body, h_env)
                self._join_into(merged, merged, h_env)
            self._block(s.orelse, merged)
            self._block(s.finalbody, merged)
            env.clear(); env.update(merged)
            self._current_env = env
            return

        if isinstance(s, ast.Return):
            v = self._eval(s.value, env) if s.value is not None else CLEAN
            self._check_reflected_html(s, v)
            if self._return_stack:
                self._return_stack[-1].append(v)
            if v == TAINTED and self._safe_stack:
                self._safe_stack[-1] &= {p for p in PURPOSES if self._safe_for(p, s.value, env)}
            if v == TAINTED and self._fn_stack and s.value is not None:
                self._current_env = env
                fn_name = self._fn_stack[-1].node.name
                self._ret_prov.setdefault(fn_name, set()).update(self._expr_sources(s.value))
                for n in walk(s.value):
                    if isinstance(n, ast.Name) and env.get(n.id) == TAINTED:
                        self._edge(n.id, f"{fn_name}()", "return")
                    label = self._source_label(n)
                    if label:
                        self._edge(label, f"{fn_name}()", "return")
            return

        if isinstance(s, ast.Match):
            v = self._eval(s.subject, env)
            branches = []
            for case in s.cases:
                c_env = dict(env)
                for n in walk(case.pattern):
                    name = getattr(n, "name", None)
                    if isinstance(name, str):
                        c_env[name] = v
                self._block(case.body, c_env)
                branches.append(c_env)
            for b in branches:
                self._join_into(env, env, b)
            return

        if isinstance(s, ast.Assert):
            self._eval(s.test, env)
            env.update(dict.fromkeys(self._guards(s.test)[0], CLEAN))
            return

        # Expr, Raise, Delete, Global, ...: just evaluate children
        for child in ast.iter_child_nodes(s):
            if isinstance(child, ast.expr):
                self._eval(child, env)

    @staticmethod
    def _join_into(target, a, b):
        def at(env, k):
            return env.get(k, env.get(k.split("\0")[0], CLEAN))
        for k in a.keys() | b.keys():
            x, y = a.get(k), b.get(k)
            target[k] = x if x == y else max(at(a, k), at(b, k))

    def _bind(self, target, value, env, rhs=None):
        if isinstance(target, ast.Name):
            argv = self._argv_of(rhs) if isinstance(rhs, (ast.List, ast.Tuple, ast.BinOp, ast.Call)) else None
            if argv is not None:
                known = self._argvs.setdefault(target.id, [])
                if known is not None and all(ast.dump(argv) != ast.dump(a) for a in known):
                    known.append(argv)
            else:  # a list in one branch, a command line in another: not known to be a list
                self._argvs[target.id] = None
            safe_for = [p for p in PURPOSES if value == TAINTED and rhs is not None and self._safe_for(p, rhs, env)]
            env[target.id] = value
            for purpose in PURPOSES:
                env.pop(target.id + purpose, None)
            env.update((target.id + purpose, CLEAN) for purpose in safe_for)
            (self._queries.add if self._is_query_object(rhs) else self._queries.discard)(target.id)
            kind = self._type_of(rhs) if rhs is not None else None
            if kind is not None:
                self._types[target.id] = kind
            else:
                self._types.pop(target.id, None)
            (self._uploads.add if self._is_upload(rhs) else self._uploads.discard)(target.id)
            resolved = isinstance(rhs, ast.Call) and isinstance(rhs.func, ast.Attribute) and rhs.func.attr in ("resolve", "realpath", "abspath")
            (self._resolved.add if resolved else self._resolved.discard)(target.id)
            origins = self._derivation(rhs) - {target.id} if rhs is not None else set()
            if origins:
                self._derived[target.id] = origins
            else:
                self._derived.pop(target.id, None)
            if rhs is not None and value == TAINTED:
                self._prov.setdefault(target.id, set()).update(self._expr_sources(rhs))
                for n in walk(rhs):
                    if isinstance(n, ast.Name) and env.get(n.id) == TAINTED and n.id != target.id:
                        self._edge(n.id, target.id, "assignment")
                    src = self._source_label(n)
                    if src:
                        self._edge(src, target.id, "source")
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._bind(elt, value, env, rhs)
        elif isinstance(target, ast.Starred):
            self._bind(target.value, value, env, rhs)
        elif isinstance(target, ast.Attribute) and self._store_attr(target, value, rhs, env):
            self._eval(target.value, env)
        elif isinstance(target, (ast.Attribute, ast.Subscript)):
            base = target.value
            if isinstance(base, ast.Attribute) and value == TAINTED \
                    and self._store_attr(base, value, rhs, env):  # self.options[k] = tainted
                return
            while isinstance(base, (ast.Attribute, ast.Subscript)):
                base = base.value
            if isinstance(base, ast.Name) and value > env.get(base.id, CLEAN):
                env[base.id] = value  # x.attr = tainted / x[k] = tainted taints x
            self._eval(target, env)
