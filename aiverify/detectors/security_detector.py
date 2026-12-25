"""Flow-sensitive, interprocedural taint analysis for Python security issues.

Every expression is given a value in a three-point lattice:

    CLEAN    < UNKNOWN   < TAINTED
    (constant   (provenance  (comes from an attacker-controlled
     or sanitised) unknown,    source: input(), sys.argv, Flask
                   e.g. a      request.*, socket.recv ...)
                   parameter)

Statements are analysed in order with an environment ``name -> lattice
value``. Branches are analysed separately and joined. Guard conditions
sanitise variables (``if x not in ALLOWED: raise`` makes ``x`` CLEAN after
the ``if``; ``if not p.startswith(BASE): raise`` does the same for ``p``).
Calls to functions defined in the same file are analysed with the actual
argument taint (context-sensitive, memoised), so taint flows through
parameters and return values.

At each sink the argument's value decides the finding:

    TAINTED -> confirmed vulnerability (e.g. CommandInjection, CRITICAL)
    UNKNOWN -> "risk" finding (e.g. OSCommand, HIGH, lower confidence)
    CLEAN   -> nothing, except for inherently dangerous APIs
               (eval, exec, os.system, os.popen), which stay "risk" findings.

Public interface (used by analyzer/engine.py):
    det = SecurityDetector(); det.visit(tree); det.issues; det.flow_edges
"""

from __future__ import annotations

import ast
import builtins
import re
from typing import Optional

from aiverify.utils.scorer import compute_confidence

CLEAN, UNKNOWN, TAINTED = 0, 1, 2

CWE = {
    "EvalTainted": "CWE-95", "EvalUsage": "CWE-95",
    "ExecTainted": "CWE-95", "ExecUsage": "CWE-95",
    "CommandInjection": "CWE-78", "OSCommand": "CWE-78",
    "SQLInjection": "CWE-89", "SQLInjectionRisk": "CWE-89",
    "PathTraversal": "CWE-22", "PathTraversalRisk": "CWE-22",
    "UnsafeDeserialization": "CWE-502", "UnsafeDeserializationRisk": "CWE-502",
    "HardcodedSecret": "CWE-798", "MongoURI": "CWE-798",
    "EmptyExcept": "CWE-390", "BroadException": "CWE-396",
    "SSRF": "CWE-918",
    "TemplateInjection": "CWE-1336", "TemplateInjectionRisk": "CWE-1336",
    "XSS": "CWE-79", "XSSRisk": "CWE-79",
    "OpenRedirect": "CWE-601",
    "XXE": "CWE-611", "XXERisk": "CWE-611",
    "TarSlip": "CWE-22",
    "JWTNoVerify": "CWE-347",
    "TLSVerifyDisabled": "CWE-295",
    "WeakPasswordHash": "CWE-916",
    "InsecureRandom": "CWE-338",
    "DebugMode": "CWE-489",
}

# ------------------------------------------------------------- knowledge --

SOURCE_CALLS = {"input", "raw_input"}
SOURCE_METHODS = {"recv", "recvfrom", "recv_into", "get_json", "get_data"}
REQUEST_ATTRS = {"args", "form", "values", "json", "data", "files", "cookies", "headers",
                 "view_args", "GET", "POST", "body", "query_params", "path_params", "stream",
                 # Django / aiohttp / Starlette spellings
                 "COOKIES", "META", "FILES", "match_info", "query", "rel_url", "query_string"}
# Methods on a request object that return client data (aiohttp/Starlette are async).
REQUEST_METHODS = {"post", "json", "text", "read", "body", "form", "get_json", "get_data"}
# Decorators that make a function an HTTP handler, so its parameters are client data.
ROUTE_DECORATORS = {"route", "get", "post", "put", "patch", "delete", "head", "options",
                    "api_route", "websocket", "api_view", "view_config"}
SOURCE_ATTRS = {("sys", "argv"), ("sys", "stdin")}

SANITIZERS = {
    "int", "float", "bool", "len", "abs", "round", "ord", "hash", "complex",
    "shlex.quote", "pipes.quote", "quote", "os.path.basename", "basename",
    "ast.literal_eval", "literal_eval", "html.escape", "escape", "markupsafe.escape",
    "re.escape", "secure_filename", "werkzeug.utils.secure_filename", "uuid.UUID",
    "json.dumps", "ipaddress.IPv4Address", "IPv4Address",
}

# Guard predicates that validate a value when they are true.
GUARD_METHODS = {"startswith", "endswith", "isdigit", "isdecimal", "isnumeric", "isalnum",
                 "isalpha", "isidentifier", "fullmatch", "match"}

# Calls whose result still identifies the input, so checking the result checks the input:
# `full = os.path.realpath(os.path.join(BASE, name))`, `parts = urlparse(url)`.
DERIVING_CALLS = {"abspath", "realpath", "normpath", "join", "resolve", "absolute", "joinpath",
                  "Path", "PurePath", "urlparse", "urlsplit", "safe_join"}
HOST_ATTRS = {"hostname", "netloc"}
SAFE_URL_CHECKS = {"url_has_allowed_host_and_scheme", "is_safe_url"}

SUBPROCESS_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}
SHELL_FUNCS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
               "commands.getoutput"}
SQL_METHODS = {"execute", "executemany", "executescript", "raw", "mogrify"}
SQL_FUNCS = {"pd.read_sql", "pd.read_sql_query", "pandas.read_sql", "pandas.read_sql_query",
             "read_sql", "read_sql_query", "RawSQL", "django.db.models.expressions.RawSQL",
             "sqlalchemy.text", "text"}
# Text that reads as an SQL statement (keywords upper case, or the text starts with one).
SQL_SHAPE_RE = re.compile(
    r"(^\s*(select|insert|update|delete|replace|merge|with)\b.*\b(from|into|set|where|values)\b)"
    r"|\b(SELECT\b.*\bFROM\b|INSERT\s+INTO\b|UPDATE\b.*\bSET\b|DELETE\s+FROM\b|WHERE\b.*[=<>]|"
    r"ORDER\s+BY\b|GROUP\s+BY\b|\bIN\s*\()", re.IGNORECASE | re.DOTALL)
SQL_UPPER_RE = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|WHERE|FROM|VALUES|ORDER BY)\b")
# argv[0] values that run their -c argument through a shell
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "/bin/sh", "/bin/bash", "/usr/bin/bash",
          "/usr/bin/env", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
DESERIALIZERS = {
    "pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "_pickle.loads",
    "dill.loads", "dill.load", "marshal.loads", "marshal.load", "jsonpickle.decode",
    "shelve.open", "yaml.unsafe_load", "yaml.full_load", "joblib.load", "torch.load",
}
SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader"}
PATH_SINKS = {"open", "io.open", "codecs.open", "send_file", "flask.send_file", "os.remove",
              "os.unlink", "shutil.rmtree", "send_from_directory",
              "flask.send_from_directory"}

HTTP_CLIENT_FUNCS = {
    "requests.get", "requests.post", "requests.put", "requests.patch", "requests.delete",
    "requests.head", "requests.options", "requests.request",
    "httpx.get", "httpx.post", "httpx.put", "httpx.patch", "httpx.delete", "httpx.request",
    "urllib.request.urlopen", "urllib.request.Request", "urlopen", "urllib.urlopen",
    "urllib2.urlopen",
}
TEMPLATE_FUNCS = {"render_template_string", "flask.render_template_string", "jinja2.Template",
                  "mako.template.Template", "Environment.from_string"}
UNSAFE_MARKUP = {"Markup", "markupsafe.Markup", "flask.Markup", "mark_safe",
                 "django.utils.safestring.mark_safe", "SafeString"}
REDIRECT_FUNCS = {"redirect", "flask.redirect", "django.shortcuts.redirect",
                  "HttpResponseRedirect", "HttpResponsePermanentRedirect",
                  "django.http.HttpResponseRedirect", "RedirectResponse",
                  "fastapi.responses.RedirectResponse", "aiohttp.web.HTTPFound", "web.HTTPFound"}
XML_PARSERS = {"lxml.etree.fromstring", "lxml.etree.parse", "lxml.etree.XML",
               "etree.fromstring", "etree.parse", "etree.XML", "xml.dom.pulldom.parseString",
               "xml.sax.parseString"}
WEAK_HASHES = {"hashlib.md5", "hashlib.sha1", "md5", "sha1"}
RANDOM_FUNCS = {"random.random", "random.randint", "random.randrange", "random.choice",
                "random.choices", "random.sample", "random.getrandbits", "random.uniform"}
SECRETISH_NAME_RE = re.compile(r"(token|secret|passw|otp|nonce|salt|session|api_?key|reset|code)",
                               re.IGNORECASE)
PASSWORD_NAME_RE = re.compile(r"passw|pwd|passphrase", re.IGNORECASE)

SECRET_NAME_RE = re.compile(
    r"(passw(or)?d|passwd|passphrase|(^|_)pwd($|_)|(^|_)pass($|_)|secret|(^|_)tokens?($|_)"
    r"|api_?key|access_?key|private_?key|credential|(^|_)auth($|_|orization))",
    re.IGNORECASE)
SECRET_VALUE_RES = [
    re.compile(r"^(ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}$"),
    re.compile(r"^(sk|rk|pk)_(live|test)_[A-Za-z0-9]{10,}$"),
    re.compile(r"^AKIA[0-9A-Z]{16}$"),
    re.compile(r"^xox[abposr]-[A-Za-z0-9-]{10,}$"),
    re.compile(r"^Bearer\s+[A-Za-z0-9\-._~+/]{10,}=*$"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]
MONGO_URI_RE = re.compile(r"mongodb(\+srv)?://[^:/\s]+:[^@/\s]+@")
LABEL_VALUE_RE = re.compile(r"[A-Z]+(?:[-_][A-Z0-9]+)*|[a-z]+(?:_[a-z]+)+")
# Values that are clearly not secrets even when the name looks like one.
NOT_SECRET_VALUES = {"", "password", "passwd", "secret", "token", "api_key", "apikey",
                     "changeme", "none", "null", "xxx", "***", "<password>", "your-password"}


def dotted(node) -> Optional[str]:
    """`a.b.c` -> "a.b.c"; anything else -> None."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def terminates(body) -> bool:
    """True if a block always leaves the current flow (raise/return/abort/...)."""
    if not body:
        return False
    last = body[-1]
    if isinstance(last, (ast.Raise, ast.Return, ast.Continue, ast.Break)):
        return True
    if isinstance(last, ast.Expr) and isinstance(last.value, ast.Call):
        name = dotted(last.value.func) or ""
        return name.split(".")[-1] in {"abort", "exit", "_exit", "fail"}
    return False


def _decorator_name(d) -> str:
    node = d.func if isinstance(d, ast.Call) else d
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""


class _Function:
    def __init__(self, node: ast.FunctionDef):
        self.node = node
        self.params = [a.arg for a in node.args.posonlyargs + node.args.args]
        self.is_route = any(_decorator_name(d) in ROUTE_DECORATORS for d in node.decorator_list)
        # Django function views: def view(request, slug): URL captures follow `request`
        self.is_view = self.params[:1] == ["request"] or self.params[:2] == ["self", "request"]

    def entry_taint(self) -> list[int]:
        """Parameter taint when the function is analysed as an entry point."""
        out = []
        for p in self.params:
            if p in ("self", "cls", "request", "req"):
                out.append(CLEAN if p in ("self", "cls") else UNKNOWN)
            elif self.is_route or self.is_view:
                out.append(TAINTED)  # path / query parameters bound by the framework
            else:
                out.append(UNKNOWN)
        return out


class SecurityDetector:
    def __init__(self, project: "Optional[Project]" = None, module: str = ""):
        self.project = project      # set when analysing a whole project (cross-file taint)
        self.module = module        # dotted module name of this file inside the project
        self.module_env: dict[str, int] = {}
        # SQL text built from unverified data: id(node) -> (node, value); reported at the
        # end unless the text reaches a known SQL sink (which reports it there instead)
        self._sql_builds: dict[int, tuple] = {}
        self._sql_consumed: set[int] = set()
        self._sql_names: dict[str, int] = {}
        self.issues: list[dict] = []
        self.flow_edges: list[dict] = []
        self._seen_issues: set = set()
        self._seen_edges: set = set()
        self.functions: dict[str, _Function] = {}  # call targets, by name (first wins)
        self._all_functions: list[_Function] = []  # every definition, incl. same-named methods
        self._summaries: dict[tuple, int] = {}
        self._in_progress: set = set()
        self._return_stack: list[list[int]] = []
        # provenance: which source labels (e.g. "request.args", "input()") reach a name
        self._prov: dict[str, set] = {}
        self._derived: dict[str, set] = {}  # path/URL variable -> names it was built from
        self._ret_prov: dict[str, set] = {}
        self._fn_stack: list[_Function] = []
        self._from_imports: dict[str, str] = {}  # local name -> "module.attr"
        self._module_aliases: dict[str, str] = {}  # "sp" -> "subprocess"

    # ------------------------------------------------------------ entry --
    def prepare(self, tree):
        """Collect functions and run flow-insensitive checks (no taint yet)."""
        if not isinstance(tree, ast.Module):
            tree = ast.Module(body=[tree], type_ignores=[])
        self._tree = tree
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn = _Function(node)
                self._all_functions.append(fn)
                self.functions.setdefault(node.name, fn)
        for node in tree.body:  # imports first, so cross-file calls resolve before the walk
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                self._record_import(node)
        self._prepass(tree)
        self._prepared = True

    def visit(self, tree):
        if not getattr(self, "_prepared", False):
            self.prepare(tree)
        tree = self._tree
        module_env: dict[str, int] = self.module_env
        self._block(tree.body, module_env)

        # Analyse every function once as an entry point, so code that is never called
        # here (e.g. a web handler) is still checked. Handler parameters are client data.
        self.module_env = module_env
        for fn in self._all_functions:
            taint = fn.entry_taint()
            for p, t in zip(fn.params, taint):
                if t == TAINTED:
                    self._prov.setdefault(p, set()).add(f"URL parameter '{p}'")
            self._call_function(fn, taint, module_env)

        self._report_sql_builds()
        self._drop_shadowed_risks()
        self.issues.sort(key=lambda i: (i["line"], i["type"]))

    def _record_import(self, s):
        if isinstance(s, ast.ImportFrom):
            base = s.module or ""
            if s.level:  # relative import: resolve against this module's package
                pkg = self.module.split(".")[:-s.level] if self.module else []
                base = ".".join([*pkg, base] if base else pkg)
            for a in s.names:
                if base:
                    self._from_imports[a.asname or a.name] = f"{base}.{a.name}"
        else:
            for a in s.names:
                if a.asname:
                    self._module_aliases[a.asname] = a.name  # import subprocess as sp

    # ---------------------------------------------------------- pre-pass --
    @staticmethod
    def _collect_param_attrs(tree) -> set[str]:
        """Attributes set straight from a method parameter (`self.command = command`). They
        are read in other methods, where `self` alone says nothing about their origin."""
        attrs = set()
        for cls in ast.walk(tree):
            if not isinstance(cls, ast.ClassDef):
                continue
            for fn in cls.body:
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                params = {a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
                          if a.arg not in ("self", "cls") and not (
                              isinstance(a.annotation, ast.Name)
                              and a.annotation.id in ("int", "float", "bool"))}
                for s in ast.walk(fn):
                    if isinstance(s, (ast.Assign, ast.AnnAssign)) and isinstance(s.value, ast.Name) \
                            and s.value.id in params:
                        for t in s.targets if isinstance(s, ast.Assign) else [s.target]:
                            if isinstance(t, ast.Attribute) and dotted(t.value) == "self":
                                attrs.add(t.attr)
        return attrs

    def _prepass(self, tree):
        """Flow-insensitive checks: tar handles, randomness used for secrets."""
        imports = {}
        for node in ast.walk(tree):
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
        self._tar_names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and is_tar_open(node.value):
                self._tar_names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if is_tar_open(item.context_expr) and isinstance(item.optional_vars, ast.Name):
                        self._tar_names.add(item.optional_vars.id)

        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                names = [dotted(t) or "" for t in targets]
                if node.value is not None and any(SECRETISH_NAME_RE.search(n.split(".")[-1]) for n in names):
                    calls = [c for c in ast.walk(node.value) if isinstance(c, ast.Call)]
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
            if is_tar and not any(k.arg == "filter" for k in node.keywords):
                self._add_issue("TarSlip", node,
                                f"tarfile {f.attr}() without filter= can write outside the target "
                                "directory (use filter='data')", "HIGH")

    # ------------------------------------------------------------ issues --
    def _add_issue(self, kind, node, message, severity, value_depth=1, **extra):
        key = (kind, node.lineno)
        if key in self._seen_issues:
            return
        self._seen_issues.add(key)
        self.issues.append({
            "type": kind,
            "line": node.lineno,
            "message": message,
            "severity": severity,
            "confidence": compute_confidence(kind, value_depth),
            "cwe": CWE.get(kind),
            **extra,
        })

    def _sink(self, node, value, confirmed, risk, what, always_risky=False, label=None,
              report_unknown=True, risk_severity="HIGH", risk_message=None):
        """Report a sink according to the lattice value of its dangerous argument.
        report_unknown=False: only attacker-controlled values are reported (for sinks
        such as HTTP clients where an unverified argument is the normal case)."""
        if value == UNKNOWN and not report_unknown:
            return
        sink = f"{label or what} (line {node.lineno})"
        if value == TAINTED:
            self._add_issue(confirmed, node, f"Attacker-controlled input reaches {what}", "CRITICAL", 2,
                            taint="tainted", sources=sorted(self._expr_sources(node)), sink=sink)
            self._edge_to_sink(node, label or what)
        elif value == UNKNOWN:
            self._add_issue(risk, node, risk_message or f"{what} with input of unverified origin",
                            risk_severity, taint="unknown", sources=[], sink=sink)
        elif always_risky:
            self._add_issue(risk, node, f"Use of {what} is dangerous; prefer a safer API", "HIGH",
                            taint="clean", sources=[], sink=sink)

    @staticmethod
    def _shell_script(argv):
        """The script element of ["bash", "-c", script, ...], else None."""
        elts = argv.elts
        exe = elts[0].value if isinstance(elts[0], ast.Constant) else None
        if not isinstance(exe, str) or exe.split("/")[-1] not in {s.split("/")[-1] for s in SHELLS}:
            return None
        for i, e in enumerate(elts[1:-1], start=1):
            if isinstance(e, ast.Constant) and e.value in ("-c", "/c", "/C", "-Command", "-lc"):
                return elts[i + 1]
        return None

    # --------------------------------------------------- SQL text building --
    @staticmethod
    def _const_fragments(node) -> list[str]:
        """The literal pieces of an interpolated SQL string, longest-first, for matching the
        executed query back to where it was built."""
        parts = []
        for c in ast.walk(node):
            if isinstance(c, ast.Constant) and isinstance(c.value, str):
                parts += [p.strip() for p in re.split(r"['\"]", c.value) if len(p.strip()) >= 4]
        return sorted(set(parts), key=len, reverse=True)

    @staticmethod
    def _const_text(node) -> str:
        parts = [c for c in ast.walk(node) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
        parts.sort(key=lambda c: (c.lineno, c.col_offset))
        return "".join(c.value for c in parts)

    def _check_sql_build(self, node, value):
        """Remember SQL text interpolated with non-constant data (f-string, +, %, format)."""
        if value == CLEAN:
            return
        text = self._const_text(node)
        if len(text) < 12 or not SQL_SHAPE_RE.search(text):
            return
        if not (SQL_UPPER_RE.search(text) or re.match(r"\s*(select|insert|update|delete)\b",
                                                       text, re.IGNORECASE)):
            return
        prev = self._sql_builds.get(id(node))
        self._sql_builds[id(node)] = (node, max(value, prev[1] if prev else CLEAN))
        if value == TAINTED:
            self._sql_prov = getattr(self, "_sql_prov", {})
            self._sql_prov.setdefault(id(node), set()).update(self._expr_sources(node))

    def _track_sql_name(self, target, value_node):
        if isinstance(target, ast.Name):
            ids = [id(n) for n in ast.walk(value_node) if id(n) in self._sql_builds]
            if ids:
                self._sql_names.setdefault(target.id, set()).update(ids)

    def _consume_sql(self, q):
        """SQL text that reaches a modelled sink is reported there, not at construction."""
        for n in ast.walk(q):
            if id(n) in self._sql_builds:
                self._sql_consumed.add(id(n))
            if isinstance(n, ast.Name) and n.id in self._sql_names:
                self._sql_consumed |= self._sql_names[n.id]

    def _report_sql_builds(self):
        reported_lines = set()
        builds = sorted(self._sql_builds.items(),
                        key=lambda kv: (kv[1][0].lineno, -(getattr(kv[1][0], "end_col_offset", 0)
                                                         - kv[1][0].col_offset)))
        for key, (node, value) in builds:
            if key in self._sql_consumed or node.lineno in reported_lines:
                continue
            # an enclosing build on the same line is the same statement
            reported_lines.add(node.lineno)
            if value == TAINTED:
                self._add_issue("SQLInjection", node,
                                "SQL statement built from attacker-controlled input "
                                "(use bound parameters)", "CRITICAL", 2, taint="tainted",
                                sources=sorted(getattr(self, "_sql_prov", {}).get(key, set())),
                                sink=f"SQL text (line {node.lineno})",
                                sql_fragments=self._const_fragments(node))
            else:
                self._add_issue("SQLInjectionRisk", node,
                                "SQL statement built by string interpolation from data of "
                                "unverified origin (use bound parameters)", "MEDIUM",
                                taint="unknown", sources=[], sink=f"SQL text (line {node.lineno})",
                                sql_fragments=self._const_fragments(node))

    def _drop_shadowed_risks(self):
        confirmed = {(CWE[i["type"]], i["line"]) for i in self.issues
                     if i["severity"] == "CRITICAL"}
        self.issues = [i for i in self.issues
                       if i["severity"] == "CRITICAL" or (i.get("cwe"), i["line"]) not in confirmed]

    # -------------------------------------------------------- flow edges --
    def _edge(self, src, dst, kind):
        key = (src, dst, kind)
        if src and dst and src != dst and key not in self._seen_edges:
            self._seen_edges.add(key)
            self.flow_edges.append({"from": src, "to": dst, "type": kind})

    def _edge_to_sink(self, node, what):
        target = f"{what} (line {node.lineno})"
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and self._current_env.get(n.id) == TAINTED:
                self._edge(n.id, target, "sink")
            src = self._source_label(n) if n is not node else None
            if src:
                self._edge(src, target, "sink")  # source used directly at the sink
            if n is not node and isinstance(n, ast.Call) and isinstance(n.func, ast.Name) \
                    and self._ret_prov.get(n.func.id):
                self._edge(f"{n.func.id}()", target, "sink")  # tainted return value

    def _expr_sources(self, node) -> set:
        """Source labels that can reach the value of `node`."""
        out = set()
        env = getattr(self, "_current_env", {}) or {}
        for n in ast.walk(node):
            label = self._source_label(n)
            if label:
                out.add(label)
            if isinstance(n, ast.Name) and env.get(n.id) == TAINTED:
                out |= self._prov.get(n.id, set())
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name):
                out |= self._ret_prov.get(n.func.id, set())
        return out

    # ---------------------------------------------------------- blocks --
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
            self._bind(s.target, v, env, s.value)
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
            if v == TAINTED and self._fn_stack and s.value is not None:
                self._current_env = env
                fn_name = self._fn_stack[-1].node.name
                self._ret_prov.setdefault(fn_name, set()).update(self._expr_sources(s.value))
                for n in ast.walk(s.value):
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
                for n in ast.walk(case.pattern):
                    name = getattr(n, "name", None)
                    if isinstance(name, str):
                        c_env[name] = v
                self._block(case.body, c_env)
                branches.append(c_env)
            for b in branches:
                self._join_into(env, env, b)
            return

        # Expr, Raise, Assert, Delete, Global, ...: just evaluate children
        for child in ast.iter_child_nodes(s):
            if isinstance(child, ast.expr):
                self._eval(child, env)

    @staticmethod
    def _join_into(target, a, b):
        for k in set(a) | set(b):
            target[k] = max(a.get(k, CLEAN), b.get(k, CLEAN))

    def _bind(self, target, value, env, rhs=None):
        if isinstance(target, ast.Name):
            env[target.id] = value
            origins = self._derivation(rhs) - {target.id} if rhs is not None else set()
            if origins:
                self._derived[target.id] = origins
            else:
                self._derived.pop(target.id, None)
            if rhs is not None and value == TAINTED:
                self._prov.setdefault(target.id, set()).update(self._expr_sources(rhs))
                for n in ast.walk(rhs):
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
        elif isinstance(target, (ast.Attribute, ast.Subscript)):
            base = target.value
            while isinstance(base, (ast.Attribute, ast.Subscript)):
                base = base.value
            if isinstance(base, ast.Name) and value > env.get(base.id, CLEAN):
                env[base.id] = value  # x.attr = tainted / x[k] = tainted taints x
            self._eval(target, env)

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
        consts = [c.value for c in ast.walk(node) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
        if any("<" in c and ">" in c for c in consts):
            self._sink(ret, value, "XSS", "XSSRisk", "HTML response", label="HTML response")

    # ---------------------------------------------------------- guards --
    @staticmethod
    def _derivation(node) -> set:
        """Names a path or URL expression is built from, or an empty set."""
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):  # BASE / name
            return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
        if isinstance(node, ast.Call):
            short = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if short in DERIVING_CALLS:
                called = {id(n) for c in ast.walk(node) if isinstance(c, ast.Call)
                          and isinstance(c.func, ast.Name) for n in [c.func]}
                return {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and id(n) not in called}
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
                    names = {n.id for a in side.args for n in ast.walk(a) if isinstance(n, ast.Name)}
                    if isinstance(op, ast.Eq):
                        return names, set()
                    if isinstance(op, ast.NotEq):
                        return set(), names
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
            if (dotted(func) or "").split(".")[-1] in SAFE_URL_CHECKS and test.args \
                    and isinstance(test.args[0], ast.Name):
                return {test.args[0].id}, set()
            if isinstance(func, ast.Attribute) and func.attr in GUARD_METHODS:
                if isinstance(func.value, ast.Name) and func.attr not in ("match", "fullmatch"):
                    return {func.value.id}, set()
                if func.attr in ("match", "fullmatch") and len(test.args) >= 2 \
                        and isinstance(test.args[1], ast.Name):
                    return {test.args[1].id}, set()
            if isinstance(func, ast.Name) and func.id == "isinstance" and test.args \
                    and isinstance(test.args[0], ast.Name):
                return {test.args[0].id}, set()
        return set(), set()

    # ------------------------------------------------------ expressions --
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
            return max(self._eval(node.body, env), self._eval(node.orelse, env))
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
            if isinstance(node, ast.DictComp):
                return max(self._eval(node.key, c_env), self._eval(node.value, c_env))
            return self._eval(node.elt, c_env)
        if isinstance(node, ast.Call):
            return self._call(node, env)
        return UNKNOWN

    # ------------------------------------------------------------ calls --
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

        if short == "format" and isinstance(node.func, ast.Attribute):
            self._check_sql_build(node, max([*args, *kwargs.values()] or [CLEAN]))
        self._check_sinks(node, name, short, args, kwargs, env)
        self._check_secret_kwargs(node)

        if self._source_label(node):
            return TAINTED
        if name in SANITIZERS or short in {"quote", "escape", "secure_filename", "literal_eval"}:
            return CLEAN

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
                    for n in ast.walk(arg_node):
                        if isinstance(n, ast.Name) and env.get(n.id) == TAINTED:
                            self._edge(n.id, param, "argument")
                        label = self._source_label(n)
                        if label:
                            self._edge(label, param, "source")
            return self._call_function(fn, arg_vals[:len(fn.params)], env)

        if self.project is not None:
            target = self._project_target(node)
            if target is not None:
                return self._call_across(node, target, args, kwargs, env)

        # Unknown callee: result is as tainted as anything that went in.
        return max([receiver, *args, *kwargs.values()] or [CLEAN])

    # ------------------------------------------------------- cross-file --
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
                for src in self._expr_sources(arg_node) or {"tainted argument"}:
                    label = f"{src} [{here}:{node.lineno}]"
                    callee._prov.setdefault(param, set()).add(label)
                    callee._edge(label, param, "cross-file")
        result = callee._call_function(fn, arg_vals[:len(fn.params)], callee.module_env)
        if result == TAINTED and isinstance(node.func, ast.Name):
            self._ret_prov.setdefault(node.func.id, set()).update(
                callee._ret_prov.get(fn.node.name, set()))
        return result

    def _call_function(self, fn: _Function, arg_vals, outer_env) -> int:
        key = (id(fn), tuple(arg_vals))  # not the name: methods of two classes may share it
        if key in self._summaries:
            return self._summaries[key]
        if key in self._in_progress:
            return max(arg_vals or [CLEAN])
        self._in_progress.add(key)
        saved_env = getattr(self, "_current_env", None)

        f_env = {k: v for k, v in outer_env.items()}
        for p, v in zip(fn.params, arg_vals):
            f_env[p] = v
        a = fn.node.args
        for extra in a.kwonlyargs + ([a.vararg] if a.vararg else []) + ([a.kwarg] if a.kwarg else []):
            f_env[extra.arg] = UNKNOWN
        if fn.params and fn.params[0] in ("self", "cls"):
            f_env[fn.params[0]] = CLEAN

        self._return_stack.append([])
        self._fn_stack.append(fn)
        self._block(fn.node.body, f_env)
        self._fn_stack.pop()
        returns = self._return_stack.pop()
        result = max(returns or [CLEAN])

        self._summaries[key] = result
        self._in_progress.discard(key)
        self._current_env = saved_env if saved_env is not None else outer_env
        return result

    # ------------------------------------------------------------ sinks --
    def _check_sinks(self, node, name, short, args, kwargs, env):
        first = args[0] if args else kwargs.get("args", kwargs.get("cmd", CLEAN))
        self._check_config_sinks(node, name, short)

        if name in HTTP_CLIENT_FUNCS or (name.split(".")[0] in ("requests", "httpx", "session", "client")
                                         and short in ("get", "post", "put", "patch", "delete",
                                                       "head", "request", "stream")
                                         and name.split(".")[0] in ("requests", "httpx")):
            url_idx = 1 if short == "request" else 0
            url = args[url_idx] if len(args) > url_idx else kwargs.get("url", CLEAN)
            self._sink(node, url, "SSRF", "SSRF", f"{name}() URL", report_unknown=False)
            return
        if name in TEMPLATE_FUNCS or short == "from_string":
            self._sink(node, first, "TemplateInjection", "TemplateInjectionRisk",
                       f"{name or short}() template source")
            return
        if name in UNSAFE_MARKUP:
            self._sink(node, first, "XSS", "XSSRisk", f"{name}() (marks text as safe HTML)")
            return
        if name in REDIRECT_FUNCS:
            target = first if args else kwargs.get("url", kwargs.get("location", CLEAN))
            self._sink(node, target, "OpenRedirect", "OpenRedirect", f"{name}() target",
                       report_unknown=False)
            return
        if name in XML_PARSERS:
            self._sink(node, first, "XXE", "XXERisk", f"{name}() (external entities)",
                       report_unknown=False)
            return

        if name == "eval":
            self._sink(node, first, "EvalTainted", "EvalUsage", "eval()", always_risky=True)
        elif name == "exec":
            self._sink(node, first, "ExecTainted", "ExecUsage", "exec()", always_risky=True)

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
                script = self._shell_script(cmd_node)
                if script is not None:
                    # ["bash", "-c", f"..."]: the -c argument is a shell command line
                    self._sink(node, self._eval(script, env), "CommandInjection", "OSCommand",
                               f"{name}() shell -c script")
                else:
                    # argument list: only the executable itself is dangerous
                    exe = self._eval(cmd_node.elts[0], env)
                    if exe == TAINTED:
                        self._sink(node, exe, "CommandInjection", "OSCommand",
                                   f"{name}() executable")
            elif cmd_node is not None and not isinstance(cmd_node, ast.Constant):
                # A command line held in a variable or built by a call: report attacker
                # data as injection, data of unknown origin as a medium-severity risk.
                self._sink(node, first, "CommandInjection", "OSCommand", f"{name}()",
                           risk_severity="MEDIUM",
                           risk_message=f"{name}() runs a command line built from data of "
                                        "unverified origin (argument/option injection)")

        elif isinstance(node.func, ast.Attribute) and short in SQL_METHODS and node.args:
            q = node.args[0]
            self._consume_sql(q)
            if not isinstance(q, ast.Constant):
                self._sink(node, first, "SQLInjection", "SQLInjectionRisk", f"SQL {short}()")
        elif (name in SQL_FUNCS or short in ("read_sql", "read_sql_query", "RawSQL")) \
                and node.args and not isinstance(node.args[0], ast.Constant):
            self._consume_sql(node.args[0])
            self._sink(node, first, "SQLInjection", "SQLInjectionRisk", f"{name or short}()")

        elif name in PATH_SINKS or (short in ("open", "send_file") and name.startswith(("io.", "codecs.", "flask."))):
            if node.args and not isinstance(node.args[0], ast.Constant):
                self._sink(node, first, "PathTraversal", "PathTraversalRisk", f"{name}() path")
        elif short in ("read_text", "read_bytes", "write_text", "write_bytes", "open") \
                and isinstance(node.func, ast.Attribute):
            recv = self._eval(node.func.value, env)
            if recv == TAINTED:
                self._sink(node, recv, "PathTraversal", "PathTraversalRisk", f"Path.{short}()")

        elif name in DESERIALIZERS:
            self._sink(node, first, "UnsafeDeserialization", "UnsafeDeserializationRisk", f"{name}()")
        elif name == "yaml.load":
            loader = next((k.value for k in node.keywords if k.arg == "Loader"),
                          node.args[1] if len(node.args) > 1 else None)
            loader_name = (dotted(loader) or "").split(".")[-1] if loader is not None else ""
            if loader_name not in SAFE_YAML_LOADERS:
                self._sink(node, first, "UnsafeDeserialization", "UnsafeDeserializationRisk",
                           "yaml.load() without SafeLoader")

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
                   for a in data for n in ast.walk(a)):
                self._add_issue("WeakPasswordHash", node,
                                f"{name}() used to hash a password; use bcrypt/argon2/scrypt",
                                "HIGH")
        if short == "run" and const_true(kw.get("debug")) and not name.startswith("subprocess"):
            self._add_issue("DebugMode", node,
                            "Web app started with debug=True (interactive debugger exposed)",
                            "MEDIUM")

    # ---------------------------------------------------------- secrets --
    @staticmethod
    def _secret_kind(name: Optional[str], value) -> Optional[str]:
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            return None
        text = value.value.strip()
        if MONGO_URI_RE.search(text):
            return "MongoURI"
        if any(r.search(text) for r in SECRET_VALUE_RES):
            return "HardcodedSecret"
        if name and SECRET_NAME_RE.search(name):
            low = text.lower()
            if low in NOT_SECRET_VALUES or " " in text or low == name.lower():
                return None
            if len(text) < 4 or re.fullmatch(r"[a-z_]+", text) and low in name.lower():
                return None
            if name.upper().endswith(("_FIELD", "_NAME", "_KEY_NAME", "_LABEL", "_PROMPT", "_URL")):
                return None
            # Label-like values ("HIGH", "CWE-798", "hardcoded_secret") are enum/config
            # constants, not credentials.
            if LABEL_VALUE_RE.fullmatch(text):
                return None
            return "HardcodedSecret"
        return None

    def _report_secret(self, kind, node):
        if kind == "MongoURI":
            self._add_issue(kind, node, "Hardcoded MongoDB URI with credentials", "HIGH")
        elif kind:
            self._add_issue(kind, node, "Possible hardcoded secret", "HIGH")

    def _check_secret_assign(self, targets, value):
        for t in targets:
            name = t.id if isinstance(t, ast.Name) else getattr(t, "attr", None)
            if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant):
                name = str(t.slice.value)
            self._report_secret(self._secret_kind(name, value), value)

    def _check_secret_kwargs(self, node: ast.Call):
        for k in node.keywords:
            if k.arg:
                self._report_secret(self._secret_kind(k.arg, k.value), k.value)

    def _check_secret_dict(self, node: ast.Dict):
        for k, v in zip(node.keys, node.values):
            key = k.value if isinstance(k, ast.Constant) and isinstance(k.value, str) else None
            self._report_secret(self._secret_kind(key, v), v)

    # ------------------------------------------------- exception smells --
    def _check_handlers(self, node):
        for h in node.handlers:
            if h.type is None and len(h.body) == 1 and isinstance(h.body[0], ast.Pass):
                self._add_issue("EmptyExcept", h, "Empty except block detected", "MEDIUM")
            elif isinstance(h.type, ast.Name) and h.type.id == "Exception":
                self._add_issue("BroadException", h, "Catching broad Exception may hide bugs",
                                "MEDIUM")


# ------------------------------------------------------------- project --

class Project:
    """Cross-file taint analysis: one detector per module, calls between project
    modules analysed with the caller's actual argument taint."""

    def __init__(self, modules: dict[str, ast.Module]):
        self.detectors = {m: SecurityDetector(project=self, module=m) for m in modules}
        self._trees = modules
        self._suffix: dict[str, list[str]] = {}
        for m in modules:
            parts = m.split(".")
            for i in range(len(parts)):
                self._suffix.setdefault(".".join(parts[i:]), []).append(m)

    def _module(self, dotted_name: str) -> Optional[str]:
        if dotted_name in self.detectors:
            return dotted_name
        hits = self._suffix.get(dotted_name, [])
        return hits[0] if len(hits) == 1 else None

    def lookup(self, qualified: str):
        mod, _, fn = qualified.rpartition(".")
        m = self._module(mod) if mod else None
        if m is None:
            return None
        det = self.detectors[m]
        f = det.functions.get(fn)
        return (det, f) if f is not None else None

    def run(self) -> dict[str, SecurityDetector]:
        for m, det in self.detectors.items():
            det.prepare(self._trees[m])
        for det in self.detectors.values():
            det.visit(det._tree)
        return self.detectors
