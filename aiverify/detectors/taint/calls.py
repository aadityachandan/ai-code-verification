"""Calls to functions we have the source of, in this file or another one of the project."""

from __future__ import annotations

import ast

from aiverify.detectors.taint.knowledge import (
    CLEAN, HTTP_CLIENT_FUNCS, LOOKUP, MAX_SOURCES, MUTATORS, NOT_A_LOOKUP, PURPOSES, SANITIZERS, TAINTED, UNKNOWN,
)
from aiverify.detectors.taint.model import FunctionInfo
from aiverify.detectors.taint.syntax import decorator_name, dotted, walk


class Calls:
    def _call(self, node: ast.Call, env) -> int:
        name = dotted(node.func) or ""
        if isinstance(node.func, ast.Name) and name not in self.functions:
            name = self._from_imports.get(name, name)  # `from subprocess import run` -> subprocess.run
        head, _, rest = name.partition(".")
        if rest and head in self._module_aliases:
            name = f"{self._module_aliases[head]}.{rest}"  # sp.run -> subprocess.run
        # method name even when the receiver is computed, e.g. (BASE / x).read_text()
        short = node.func.attr if isinstance(node.func, ast.Attribute) else name.split(".")[-1]
        args = [self._eval(a, env) for a in node.args]
        kwargs = {k.arg: self._eval(k.value, env) for k in node.keywords}
        receiver = self._eval(node.func.value, env) if isinstance(node.func, ast.Attribute) else CLEAN
        self._current_env = env

        if short == "relative_to" and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            # target.relative_to(root) raises when target is outside root, if ".." is gone already
            if node.func.value.id in self._resolved:
                env.update(dict.fromkeys(self._origins({node.func.value.id}), CLEAN))
        if short == "format" and isinstance(node.func, ast.Attribute):
            self._check_sql_build(node, max([*args, *kwargs.values()] or [CLEAN]))
        self._check_sinks(node, name, short, args, kwargs, env)
        if id(node) in self._learned:
            self._check_learned_sink(node, args, kwargs, env)
        self._check_secret_kwargs(node)

        if self._source_label(node):
            return TAINTED
        if name in SANITIZERS or short in {"quote", "escape", "secure_filename"}:
            return CLEAN

        if isinstance(node.func, ast.Attribute) and short in MUTATORS:
            added = max([*args, *kwargs.values()] or [CLEAN])
            recv = node.func.value
            if isinstance(recv, ast.Name) and recv.id in env and added > env[recv.id]:
                env[recv.id] = added  # cmd.append(host) makes cmd as untrusted as host
                if added == TAINTED:
                    for a in [*node.args, *(k.value for k in node.keywords)]:
                        self._prov.setdefault(recv.id, set()).update(self._expr_sources(a))
                        for n in walk(a):
                            if isinstance(n, ast.Name) and env.get(n.id) == TAINTED:
                                self._edge(n.id, recv.id, "assignment")
            elif isinstance(recv, ast.Attribute) and added == TAINTED:
                self._store_attr(recv, added, node.args[0] if node.args else None, env)
        if short == "get" and isinstance(node.func, ast.Attribute) and receiver == CLEAN \
                and name not in HTTP_CLIENT_FUNCS and (
                    isinstance(node.func.value, ast.Dict)
                    or isinstance(node.func.value, ast.Name) and node.func.value.id in self._tables):
            return max(args[1:] or [CLEAN])  # TABLE.get(key): one of our own constants

        method = self._method_target(node)
        if method is not None and not (isinstance(node.func, ast.Name) and node.func.id in self.functions):
            return self._call_method(node, method, args, kwargs, receiver, env)

        if isinstance(node.func, ast.Name) and node.func.id in self.functions:
            fn = self.functions[node.func.id]
            arg_vals = list(args) + [CLEAN] * max(0, len(fn.params) - len(args))
            for k, v in kwargs.items():
                if k in fn.params:
                    arg_vals[fn.params.index(k)] = v
            # provenance + flow edges into parameters
            pairs = list(zip(fn.params, node.args)) + \
                [(k.arg, k.value) for k in node.keywords if k.arg in fn.params]
            for param, arg_node in pairs:
                if self._eval(arg_node, env) == TAINTED:
                    self._prov.setdefault(param, set()).update(self._expr_sources(arg_node))
                    for n in walk(arg_node):
                        if isinstance(n, ast.Name) and env.get(n.id) == TAINTED:
                            self._edge(n.id, param, "argument")
                        label = self._source_label(n)
                        if label:
                            self._edge(label, param, "source")
            result = self._call_function(fn, arg_vals[:len(fn.params)], env)
            self._call_safe[id(node)] = self._last_safe
            return result

        if self.project is not None:
            target = self._project_target(node)
            if target is not None:
                return self._call_across(node, target, args, kwargs, env)

        if receiver != TAINTED and LOOKUP.match(short) and not NOT_A_LOOKUP.match(name) and name not in HTTP_CLIENT_FUNCS \
                and name.rpartition(".")[0] not in self._http_clients:
            rest = args[1:] if short == "get" else []  # d.get(key, default)
            keys = [a for a in [*args, *kwargs.values()] if a == TAINTED]
            found = max([receiver, *rest, *([UNKNOWN] if keys else [*args, *kwargs.values()])] or [CLEAN])
            return found

        # Unknown callee: result is as tainted as anything that went in.
        return max([receiver, *args, *kwargs.values()] or [CLEAN])

    def _call_method(self, node, fn, args, kwargs, receiver, env) -> int:
        """Call a method of a class whose source we have, here or in another module."""
        owner = fn.cls.detector
        bound = 0 if fn.static else 1
        if isinstance(node.func, ast.Attribute) and self._type_of(node.func.value) is None and \
                node.func.attr == fn.node.name and fn.node.name != "__init__" and not any(
                    decorator_name(d) == "classmethod" for d in fn.node.decorator_list):
            bound = 0  # Class.method(obj, x)
        params = fn.params
        arg_vals = [CLEAN] * bound + list(args)
        arg_vals += [CLEAN] * max(0, len(params) - len(arg_vals))
        arg_vals = arg_vals[:len(params)]
        for k, v in kwargs.items():
            if k in params:
                arg_vals[params.index(k)] = v
        starred = [v for a, v in zip(node.args, args) if isinstance(a, ast.Starred)]
        if starred:
            arg_vals = arg_vals[:bound] + [max(v, *starred) for v in arg_vals[bound:]]
        pairs = list(zip(params[bound:], node.args)) + \
            [(k.arg, k.value) for k in node.keywords if k.arg in params]
        for param, arg_node in pairs:
            if self._eval(arg_node, env) == TAINTED:
                sources = self._expr_sources(arg_node)
                if owner is not self:
                    here = f"{self.module or '<this file>'}:{node.lineno}"
                    sources = {src if src.endswith("]") else f"{src} [{here}]"
                               for src in sources or {"tainted argument"}}
                    for label in sources:
                        owner._edge(label, param, "cross-file")
                owner._prov.setdefault(param, set()).update(sources)
                if owner is self:
                    for n in walk(arg_node):
                        if isinstance(n, ast.Name) and env.get(n.id) == TAINTED:
                            self._edge(n.id, param, "argument")
                        label = self._source_label(n)
                        if label:
                            self._edge(label, param, "source")
        self._current_env = env
        result = owner._call_function(fn, arg_vals, owner.module_env)
        self._call_safe[id(node)] = owner._last_safe
        self._current_env = env
        if fn.node.name == "__init__":  # the new object: as untrusted as what it was built from
            return max([UNKNOWN if a == TAINTED else a for a in [*args, *kwargs.values()]] or [CLEAN])
        if result == TAINTED:
            self._ret_prov.setdefault(dotted(node.func) or fn.node.name, set()).update(
                owner._ret_prov.get(fn.node.name, set()))
        if any(isinstance(n, (ast.Return, ast.Yield, ast.YieldFrom)) for n in walk(fn.node)):
            abstract = not any(isinstance(n, (ast.Return, ast.Yield, ast.YieldFrom)) and n.value is not None
                               for n in walk(fn.node))
            return max(result, receiver) if not abstract else max([receiver, *args, *kwargs.values()])
        return max([receiver, *args, *kwargs.values()] or [CLEAN])

    def _project_target(self, node):
        """(detector, function) for a call into another module of the project."""
        if isinstance(node.func, ast.Name):
            qual = self._from_imports.get(node.func.id)
        else:
            name = dotted(node.func)
            if not name or "." not in name:
                return None
            head, _, rest = name.partition(".")
            mod = self._from_imports.get(head) or self._module_aliases.get(head) or head
            qual = f"{mod}.{rest}"
        return self.project.lookup(qual) if qual else None

    def _call_across(self, node, target, args, kwargs, env):
        callee, fn = target
        arg_vals = list(args) + [CLEAN] * max(0, len(fn.params) - len(args))
        for k, v in kwargs.items():
            if k in fn.params:
                arg_vals[fn.params.index(k)] = v
        here = self.module or "<this file>"
        pairs = list(zip(fn.params, node.args)) + \
            [(k.arg, k.value) for k in node.keywords if k.arg in fn.params]
        for param, arg_node in pairs:
            if self._eval(arg_node, env) == TAINTED:
                known = callee._prov.setdefault(param, set())
                for src in sorted(self._expr_sources(arg_node)) or ["tainted argument"]:
                    # Name the file where the input entered, not every file it passed through:
                    # labels that grow with each hop use up all memory on large projects.
                    label = src if src.endswith("]") else f"{src} [{here}:{node.lineno}]"
                    if label not in known and len(known) >= MAX_SOURCES:
                        break
                    known.add(label)
                    callee._edge(label, param, "cross-file")
        result = callee._call_function(fn, arg_vals[:len(fn.params)], callee.module_env)
        self._call_safe[id(node)] = callee._last_safe
        if result == TAINTED and isinstance(node.func, ast.Name):
            self._ret_prov.setdefault(node.func.id, set()).update(
                callee._ret_prov.get(fn.node.name, set()))
        return result

    def _call_function(self, fn: FunctionInfo, arg_vals, outer_env) -> int:
        key = (id(fn), tuple(arg_vals))  # not the name: methods of two classes may share it
        if key in self._summaries:
            self._last_safe = self._summaries_safe.get(key, frozenset())
            return self._summaries[key]
        self._last_safe = frozenset()
        if key in self._in_progress:
            return max(arg_vals or [CLEAN])
        self._in_progress.add(key)
        saved_env = getattr(self, "_current_env", None)

        f_env = {k: v for k, v in outer_env.items()}
        for p, v in zip(fn.params, arg_vals):
            f_env[p] = v
            for purpose in PURPOSES:
                f_env.pop(p + purpose, None)
        a = fn.node.args
        for extra in a.kwonlyargs + ([a.vararg] if a.vararg else []) + ([a.kwarg] if a.kwarg else []):
            f_env[extra.arg] = UNKNOWN
        if fn.params and fn.params[0] in ("self", "cls"):
            f_env[fn.params[0]] = CLEAN
        for k in [k for k in f_env if k.startswith(("self.", "cls."))]:
            del f_env[k]
        saved_types, self._types = self._types, {k: v for k, v in self._types.items() if k not in fn.params}
        saved_argvs, self._argvs = self._argvs, {}

        self._return_stack.append([])
        self._safe_stack.append(set(PURPOSES))
        self._fn_stack.append(fn)
        self._block(fn.node.body, f_env)
        self._fn_stack.pop()
        returns = self._return_stack.pop()
        result = max(returns or [CLEAN])
        self._last_safe = self._summaries_safe[key] = frozenset(self._safe_stack.pop())

        self._types, self._argvs = saved_types, saved_argvs
        self._summaries[key] = result
        self._in_progress.discard(key)
        self._current_env = saved_env if saved_env is not None else outer_env
        return result
