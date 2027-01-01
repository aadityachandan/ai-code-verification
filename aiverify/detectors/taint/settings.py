"""Checks that need no taint: unsafe options, tar extraction, weak randomness, swallowed errors."""

from __future__ import annotations

import ast

from aiverify.detectors.taint.knowledge import PASSWORD_NAME_RE, RANDOM_FUNCS, SECRETISH_NAME_RE, WEAK_HASHES
from aiverify.detectors.taint.syntax import dotted, walk


class Settings:
    def _prepass(self, tree):
        """Flow-insensitive checks: tar handles, randomness used for secrets."""
        imports = {}
        for node in walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    imports[a.asname or a.name] = f"{node.module}.{a.name}"
            elif isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        imports[a.asname] = a.name

        def resolve(call):
            name = dotted(call.func) or ""
            head, _, rest = name.partition(".")
            if head in imports:
                return imports[head] + (f".{rest}" if rest else "")
            return name

        def is_tar_open(expr):
            return isinstance(expr, ast.Call) and resolve(expr) in (
                "tarfile.open", "tarfile.TarFile", "tarfile.TarFile.open")

        self._param_attrs = self._collect_param_attrs(tree)
        self._tables = {t.id for n in walk(tree) if isinstance(n, ast.Assign) and isinstance(n.value, ast.Dict)
                        for t in n.targets if isinstance(t, ast.Name)}
        self._tar_names = set()
        for node in walk(tree):
            if isinstance(node, ast.Assign) and is_tar_open(node.value):
                self._tar_names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if is_tar_open(item.context_expr) and isinstance(item.optional_vars, ast.Name):
                        self._tar_names.add(item.optional_vars.id)

        for node in walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                names = [dotted(t) or "" for t in targets]
                if node.value is not None and any(SECRETISH_NAME_RE.search(n.split(".")[-1]) for n in names):
                    calls = [c for c in walk(node.value) if isinstance(c, ast.Call)]
                    if any(resolve(c) in RANDOM_FUNCS for c in calls):
                        self._add_issue("InsecureRandom", node,
                                        f"`random` used to generate {names[0]}; use the secrets module",
                                        "MEDIUM")
            elif isinstance(node, ast.Call):
                self._tar_names_check(node)

    def _tar_names_check(self, node):
        f = node.func
        if isinstance(f, ast.Attribute) and f.attr in ("extractall", "extract"):
            recv = f.value
            is_tar = (isinstance(recv, ast.Name) and recv.id in self._tar_names) or (
                isinstance(recv, ast.Call) and (dotted(recv.func) or "").endswith("tarfile.open"))
            # An own function as filter= may let everything through
            safe = any(k.arg == "filter" and (dotted(k.value) or "").split(".")[-1] in ("data_filter", "tar_filter")
                       or k.arg == "filter" and isinstance(k.value, ast.Constant) and k.value.value in ("data", "tar")
                       for k in node.keywords)
            if is_tar and not safe:
                self._add_issue("TarSlip", node,
                                f"tarfile {f.attr}() without filter= can write outside the target "
                                "directory (use filter='data')", "HIGH")

    def _check_config_sinks(self, node, name, short):
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        const_false = lambda v: isinstance(v, ast.Constant) and v.value is False
        const_true = lambda v: isinstance(v, ast.Constant) and v.value is True
        if name.split(".")[0] in ("requests", "httpx") and const_false(kw.get("verify")):
            self._add_issue("TLSVerifyDisabled", node,
                            f"{name}(verify=False) disables TLS certificate checks", "MEDIUM")
        if name in ("jwt.decode", "jose.jwt.decode"):
            opts = kw.get("options")
            no_verify = const_false(kw.get("verify")) or (
                isinstance(opts, ast.Dict) and any(
                    isinstance(k, ast.Constant) and k.value == "verify_signature" and const_false(v)
                    for k, v in zip(opts.keys, opts.values)))
            algs = kw.get("algorithms")
            none_alg = isinstance(algs, (ast.List, ast.Tuple)) and any(
                isinstance(e, ast.Constant) and str(e.value).lower() == "none" for e in algs.elts)
            if no_verify or none_alg:
                self._add_issue("JWTNoVerify", node,
                                "JWT decoded without verifying its signature", "HIGH")
        if name in WEAK_HASHES or (name == "hashlib.new" and node.args and isinstance(
                node.args[0], ast.Constant) and str(node.args[0].value).lower() in ("md5", "sha1")):
            data = node.args[1:] if name == "hashlib.new" else node.args
            if any(isinstance(n, (ast.Name, ast.Attribute)) and PASSWORD_NAME_RE.search(dotted(n) or "")
                   for a in data for n in walk(a)):
                self._add_issue("WeakPasswordHash", node,
                                f"{name}() used to hash a password; use bcrypt/argon2/scrypt",
                                "HIGH")
        if short == "run" and const_true(kw.get("debug")) and not name.startswith("subprocess"):
            self._add_issue("DebugMode", node,
                            "Web app started with debug=True (interactive debugger exposed)",
                            "MEDIUM")

    def _check_handlers(self, node):
        for h in node.handlers:
            if h.type is None and len(h.body) == 1 and isinstance(h.body[0], ast.Pass):
                self._add_issue("EmptyExcept", h, "Empty except block detected", "MEDIUM")
            elif isinstance(h.type, ast.Name) and h.type.id == "Exception":
                self._add_issue("BroadException", h, "Catching broad Exception may hide bugs",
                                "MEDIUM")
