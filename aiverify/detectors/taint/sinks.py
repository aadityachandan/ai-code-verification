"""Dangerous calls: what reaches a shell, a database, a file, a template or a browser."""

from __future__ import annotations

import ast
import re
from typing import Optional

from aiverify.detectors import library_rules
from aiverify.detectors.taint.fetches import passed_on
from aiverify.detectors.taint.knowledge import (
    CLEAN, CWE, DESERIALIZERS, DESERIALIZERS_IF, DESERIALIZERS_UNLESS, EXEC_FUNCS, HIDDEN_EVAL, HOST, HTTP_CLIENT_FUNCS,
    LAUNCHERS, MARKUP, NOT_A_DATABASE, OPTION_PROGRAMS, PATH, PATH_SINKS, REDIRECT_FUNCS, SAFE_YAML_LOADERS, SHELL_FUNCS, SHELLS, SITE,
    SQL_FUNCS, SQL_METHODS, SUBPROCESS_FUNCS, TAINTED, TEMPLATE_FUNCS, UNKNOWN, UNSAFE_MARKUP, XML_PARSERS,
)
from aiverify.detectors.taint.syntax import dotted, walk


class Sinks:
    def _check_sinks(self, node, name, short, args, kwargs, env):
        first = args[0] if args else kwargs.get("args", kwargs.get("cmd", CLEAN))
        self._check_config_sinks(node, name, short)

        if name in HTTP_CLIENT_FUNCS or (name.split(".")[0] in ("requests", "httpx") or name.rpartition(".")[0] in self._http_clients) \
                and short in ("get", "post", "put", "patch", "delete", "head", "request", "stream"):
            url_idx = 1 if short in ("request", "stream") else 0
            url = args[url_idx] if len(args) > url_idx else kwargs.get("url", CLEAN)
            url_node = node.args[url_idx] if len(node.args) > url_idx else next(
                (k.value for k in node.keywords if k.arg == "url"), None)
            url = self._url_host(url_node, env, url)
            if url != CLEAN and isinstance(url_node, ast.Call) and dotted(url_node.func) in self._address_checkers or \
                    url == TAINTED and isinstance(url_node, ast.Name) and env.get(url_node.id + HOST) == CLEAN and self._address_checkers:
                self._check_redirects(node, url_node, name)
                url = CLEAN
            if url == UNKNOWN:
                self._note_fetch(node, url_node, name)
            self._sink(node, url, "SSRF", "SSRF", f"{name}() URL", report_unknown=False)
            return
        if name in TEMPLATE_FUNCS or short == "from_string":
            self._sink(node, first, "TemplateInjection", "TemplateInjectionRisk",
                       f"{name or short}() template source")
            return
        if name in UNSAFE_MARKUP:
            self._sink(node, self._unless_safe(MARKUP, node.args[0] if node.args else None, env, first), "XSS", "XSSRisk",
                       f"{name}() (marks text as safe HTML)")
            return
        if name in REDIRECT_FUNCS:
            target = first if args else kwargs.get("url", kwargs.get("location", CLEAN))
            to = node.args[0] if node.args else None
            if to is not None:
                target = self._unless_safe(SITE, to, env, target)  # what follows "?" does not pick the site
            if target == CLEAN and isinstance(to, ast.Name) and to.id in self._slash_checked \
                    and self._prov.get(to.id) and not self._knows_double_slash:
                target = TAINTED  # "//evil.example" starts with "/" as well, and is another site
            self._sink(node, target, "OpenRedirect", "OpenRedirect", f"{name}() target",
                       report_unknown=False)
            return
        if name in XML_PARSERS:
            self._sink(node, first, "XXE", "XXERisk", f"{name}() (external entities)",
                       report_unknown=False)
            return

        if name == "eval":
            self._sink(node, first, "EvalTainted", "EvalUsage", "eval()", always_risky=True)
            self._code_in_text(node, env)
        elif name == "exec":
            self._sink(node, first, "ExecTainted", "ExecUsage", "exec()", always_risky=True)
            self._code_in_text(node, env)

        elif name in HIDDEN_EVAL and (args or kwargs):
            self._sink(node, first, "EvalTainted", "EvalUsage", f"{name}() (evaluates its text as code)",
                       risk_severity="MEDIUM")
        elif name in EXEC_FUNCS and len(args) > EXEC_FUNCS[name]:
            self._sink(node, args[EXEC_FUNCS[name]], "CommandInjection", "OSCommand",
                       f"{name}() program", report_unknown=name != "os.startfile")
        elif name == "asyncio.create_subprocess_exec" and node.args:
            argv = ast.List(elts=list(node.args), ctx=ast.Load())
            ast.copy_location(argv, node)
            self._check_argv(node, name, argv, env)
        elif short == "exec_command" and isinstance(node.func, ast.Attribute) and node.args:
            self._sink(node, first, "CommandInjection", "OSCommand", "exec_command() (remote shell)",
                       risk_severity="MEDIUM")
        elif name in SHELL_FUNCS:
            self._sink(node, first, "CommandInjection", "OSCommand", f"{name}()",
                       always_risky=name in ("os.system", "os.popen"))
        elif name.startswith("subprocess.") and short in SUBPROCESS_FUNCS:
            shell = next((k for k in node.keywords if k.arg == "shell"), None)
            shell_on = shell is not None and not (
                isinstance(shell.value, ast.Constant) and not shell.value.value)
            cmd_node = node.args[0] if node.args else None
            if shell_on:
                self._sink(node, first, "CommandInjection", "OSCommand", f"{name}(shell=True)")
            elif isinstance(cmd_node, (ast.List, ast.Tuple)) and cmd_node.elts:
                self._check_argv(node, name, cmd_node, env)
            elif cmd_node is not None and not isinstance(cmd_node, ast.Constant):
                # A command line held in a variable or built by a call: report attacker
                # data as injection, data of unknown origin as a medium-severity risk.
                argvs = self._argvs_of(cmd_node)
                if argvs:
                    before = len(self.issues)
                    for argv in argvs:  # one per branch that builds the list
                        self._check_argv(node, name, argv, env)
                        if len(self.issues) > before:
                            return
                    if all(isinstance(a.elts[0], ast.Constant) for a in argvs):
                        return  # fixed programs, as when the list is written in the call
                    if first == TAINTED:  # no shell and a fixed program: only its arguments
                        first = UNKNOWN
                self._sink(node, first, "CommandInjection", "OSCommand", f"{name}()",
                           risk_severity="MEDIUM",
                           risk_message=f"{name}() runs a command line built from data of "
                                        "unverified origin (argument/option injection)")

        elif isinstance(node.func, ast.Attribute) and short in SQL_METHODS and node.args \
                and dotted(node.func.value) not in self._modules \
                and not NOT_A_DATABASE.search((dotted(node.func.value) or "").split(".")[-1]):
            q = node.args[0]
            self._consume_sql(q)
            if not isinstance(q, ast.Constant) and not self._is_query_object(q):
                self._sink(node, first, "SQLInjection", "SQLInjectionRisk", f"SQL {short}()",
                           risk_severity="MEDIUM" if self._as_given(q) else "HIGH")
        elif (name in SQL_FUNCS or short in ("read_sql", "read_sql_query", "RawSQL")) \
                and node.args and not isinstance(node.args[0], ast.Constant):
            self._consume_sql(node.args[0])
            self._sink(node, first, "SQLInjection", "SQLInjectionRisk", f"{name or short}()")

        elif name in PATH_SINKS or (short in ("open", "send_file") and name.startswith(("io.", "codecs.", "flask."))):
            if node.args and not isinstance(node.args[0], ast.Constant):
                self._sink(node, self._unless_safe(PATH, node.args[0], env, first), "PathTraversal", "PathTraversalRisk", f"{name}() path",
                           risk_severity="HIGH" if self._is_built(node.args[0]) else "MEDIUM")
        elif short in ("read_text", "read_bytes", "write_text", "write_bytes", "open") \
                and isinstance(node.func, ast.Attribute):
            recv = self._unless_safe(PATH, node.func.value, env, self._eval(node.func.value, env))
            if recv == TAINTED and (short != "open" or node.args or node.keywords):  # ticket.open() is no file
                self._sink(node, recv, "PathTraversal", "PathTraversalRisk", f"Path.{short}()")

        elif name in DESERIALIZERS:
            self._sink(node, first, "UnsafeDeserialization", "UnsafeDeserializationRisk", f"{name}()")
        elif name in DESERIALIZERS_IF or name in DESERIALIZERS_UNLESS:
            key, wanted = DESERIALIZERS_IF.get(name) or DESERIALIZERS_UNLESS[name]
            given = next((k.value for k in node.keywords if k.arg == key), None)
            on = isinstance(given, ast.Constant) and given.value is wanted
            if on == (name in DESERIALIZERS_IF):
                self._sink(node, first, "UnsafeDeserialization", "UnsafeDeserializationRisk", f"{name}()")
        elif short == "recv_pyobj" and isinstance(node.func, ast.Attribute):
            self._add_issue("UnsafeDeserializationRisk", node, "recv_pyobj() unpickles data from the network",
                            "HIGH", taint="unknown", sources=[], sink=f"recv_pyobj() (line {node.lineno})")
        elif name == "yaml.load":
            loader = next((k.value for k in node.keywords if k.arg == "Loader"),
                          node.args[1] if len(node.args) > 1 else None)
            loader_name = (dotted(loader) or "").split(".")[-1] if loader is not None else ""
            if loader_name not in SAFE_YAML_LOADERS:
                self._sink(node, first, "UnsafeDeserialization", "UnsafeDeserializationRisk",
                           "yaml.load() without SafeLoader")

    def _as_given(self, node) -> bool:
        """`def run(self, query): cursor.execute(query)`: whoever calls it writes the SQL."""
        return bool(self._fn_stack and passed_on(self._fn_stack[-1].node, node))

    def _is_built(self, node) -> bool:
        """Is this path put together from parts here? `open(path)` alone says little."""
        return isinstance(node, (ast.BinOp, ast.JoinedStr)) or bool(self._derivation(node)) \
            or isinstance(node, ast.Name) and node.id in self._derived

    def _check_learned_sink(self, node, args, kwargs, env):
        qualified, rule = self._learned[id(node)]
        if rule["kind"] != "sink":
            return
        confirmed, risk = library_rules.CATEGORIES[rule["category"]]
        if any(i["line"] == node.lineno and i.get("cwe") == CWE.get(confirmed) for i in self.issues):
            return  # a built-in rule already reported it
        value = args[rule["arg"]] if len(args) > rule["arg"] else kwargs.get(rule["name"], CLEAN)
        given = node.args[rule["arg"]] if len(node.args) > rule["arg"] else None
        if confirmed == "PathTraversal" and (self._is_upload(given) or isinstance(given, ast.Name) and given.id in self._uploads):
            return  # Image.open(request.files["photo"]) reads the upload itself, no file name is involved
        if confirmed == "PathTraversal":
            value = self._unless_safe(PATH, given, env, value)
        if rule["category"] == "ssrf":
            url = node.args[rule["arg"]] if len(node.args) > rule["arg"] else next(
                (k.value for k in node.keywords if k.arg == rule["name"]), None)
            value = self._url_host(url, env, value)
        self._sink(node, value, confirmed, risk, f"{qualified}()", risk_severity="MEDIUM",
                   report_unknown=rule["category"] not in library_rules.TAINTED_ONLY
                   and not rule.get("tainted_only"))

    @staticmethod
    def _is_upload(node) -> bool:
        """request.files["photo"], request.files.get("photo"): an open file."""
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get":
            node = node.func
        return isinstance(node, (ast.Subscript, ast.Attribute)) and dotted(node.value) in ("request.files", "flask.request.files")

    def _argvs_of(self, node) -> list[ast.List]:
        """The argument lists a command may be; empty when it may be something else."""
        if isinstance(node, ast.Name):
            return self._argvs.get(node.id) or []
        argv = self._argv_of(node)
        return [argv] if argv is not None else []

    def _argv_of(self, node) -> Optional[ast.List]:
        """The argument list behind `["git", "log"] + args` or `shlex.split(f"git log {x}")`,
        as far as its program is known."""
        if isinstance(node, (ast.List, ast.Tuple)):
            return node if node.elts and not isinstance(node.elts[0], ast.Starred) else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            known = self._argvs_of(node.left)
            left = known[0] if len(known) == 1 else None
            return left and ast.copy_location(ast.List(elts=[*left.elts, node.right], ctx=ast.Load()), node)
        if isinstance(node, ast.Call) and dotted(node.func) in ("shlex.split", "split") and node.args \
                and isinstance(node.args[0], ast.JoinedStr):
            first = node.args[0].values[0]
            if isinstance(first, ast.Constant) and re.match(r"\s*[\w./-]+\s", str(first.value)):
                program = ast.copy_location(ast.Constant(str(first.value).split()[0]), node)
                rest = [v.value for v in node.args[0].values if isinstance(v, ast.FormattedValue)]
                return ast.copy_location(ast.List(elts=[program, *rest], ctx=ast.Load()), node)
        return None

    def _check_argv(self, node, name, argv, env):
        """An argument list: the program itself, a shell's -c script, or an option."""
        script = self._shell_script(argv)
        if script is not None:
            # ["bash", "-c", f"..."]: the -c argument is a shell command line
            self._sink(node, self._eval(script, env), "CommandInjection", "OSCommand",
                       f"{name}() shell -c script")
            return
        exe = argv.elts[0]
        if self._eval(exe, env) == TAINTED:
            self._sink(node, TAINTED, "CommandInjection", "OSCommand", f"{name}() executable")
            return
        program = exe.value if isinstance(exe, ast.Constant) and isinstance(exe.value, str) else ""
        program = program.replace("\\", "/").rsplit("/", 1)[-1].removesuffix(".exe").lower()
        if program not in OPTION_PROGRAMS:
            return
        for arg in argv.elts[1:]:
            if isinstance(arg, ast.Constant):
                if arg.value == "--":
                    return  # everything after it is an operand, never an option
                continue
            if isinstance(arg, ast.JoinedStr) and arg.values and isinstance(arg.values[0], ast.Constant) \
                    or isinstance(arg, ast.BinOp) and isinstance(arg.left, ast.Constant):
                continue  # "--name=" + value cannot start a new option
            value = self._eval(arg, env)
            if value == CLEAN:
                continue
            self._add_issue(
                "ArgumentInjection", node,
                f"{'Attacker-controlled input' if value == TAINTED else 'A value of unverified origin'} is passed "
                f"to `{program}` and may be read as an option if it starts with '-' (put '--' before it)",
                "HIGH" if value == TAINTED else "MEDIUM", taint="tainted" if value == TAINTED else "unknown",
                sources=sorted(self._expr_sources(arg)) if value == TAINTED else [],
                sink=f"{program} arguments (line {node.lineno})")
            if value == TAINTED:
                self._edge_to_sink(node, f"{program} arguments")
            return

    def _code_in_text(self, node, env):
        """exec("result = eval(text)"): the constant text is a part of the program like any other."""
        text = node.args[0] if node.args else None
        if not isinstance(text, ast.Constant) or not isinstance(text.value, str):
            return
        try:
            inner = ast.parse(text.value.strip())
        except (SyntaxError, ValueError):
            return
        for n in ast.walk(inner):
            if hasattr(n, "lineno"):
                n.lineno, n.end_lineno = node.lineno, node.end_lineno
        self._block(inner.body, env)
        self._current_env = env

    @staticmethod
    def _shell_script(argv):
        """The script element of ["bash", "-c", script, ...] or ["sudo", "bash", "-c", script, ...], else None."""
        elts, shells = argv.elts, {s.split("/")[-1] for s in SHELLS}
        for n, e in enumerate(elts):
            program = e.value.split("/")[-1] if isinstance(e, ast.Constant) and isinstance(e.value, str) else None
            if program in shells:
                elts = elts[n:]
                break
            if program is None or n == 0 and program not in LAUNCHERS:
                return None
        else:
            return None
        for i, e in enumerate(elts[1:-1], start=1):
            if isinstance(e, ast.Constant) and e.value in ("-c", "/c", "/C", "-Command", "-lc"):
                return elts[i + 1]
        return None

    def _check_reflected_html(self, ret, value):
        """A web handler returning an HTML string with attacker data interpolated."""
        if value != TAINTED or not self._fn_stack:
            return
        fn = self._fn_stack[-1]
        if not fn or not (fn.is_route or fn.is_view):
            return
        node = ret.value
        if isinstance(node, ast.Call) and node.args:  # HttpResponse(...), make_response(...)
            node = node.args[0]
        if not isinstance(node, (ast.JoinedStr, ast.BinOp)):
            return
        consts = [c.value for c in walk(node) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
        if any("<" in c and ">" in c for c in consts):
            self._sink(ret, value, "XSS", "XSSRisk", "HTML response", label="HTML response")
