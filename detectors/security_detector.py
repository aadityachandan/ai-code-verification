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

from utils.scorer import compute_confidence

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
}

# ------------------------------------------------------------- knowledge --

SOURCE_CALLS = {"input", "raw_input"}
SOURCE_METHODS = {"recv", "recvfrom", "recv_into", "get_json", "get_data"}
REQUEST_ATTRS = {"args", "form", "values", "json", "data", "files", "cookies", "headers",
                 "view_args", "GET", "POST", "body", "query_params", "path_params", "stream"}
SOURCE_ATTRS = {("sys", "argv"), ("sys", "stdin")}

SANITIZERS = {
    "int", "float", "bool", "len", "abs", "round", "ord", "hash", "complex",
    "shlex.quote", "pipes.quote", "quote", "os.path.basename", "basename",
    "ast.literal_eval", "literal_eval", "html.escape", "escape", "markupsafe.escape",
    "re.escape", "secure_filename", "werkzeug.utils.secure_filename", "uuid.UUID",
    "json.dumps",
}

# Guard predicates that validate a value when they are true.
GUARD_METHODS = {"startswith", "endswith", "isdigit", "isdecimal", "isnumeric", "isalnum",
                 "isalpha", "isidentifier", "fullmatch", "match"}

SUBPROCESS_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}
SHELL_FUNCS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
               "commands.getoutput"}
SQL_METHODS = {"execute", "executemany", "executescript", "raw", "mogrify"}
DESERIALIZERS = {
    "pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "_pickle.loads",
    "dill.loads", "dill.load", "marshal.loads", "marshal.load", "jsonpickle.decode",
    "shelve.open", "yaml.unsafe_load", "yaml.full_load", "joblib.load", "torch.load",
}
SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader"}
PATH_SINKS = {"open", "io.open", "codecs.open", "send_file", "flask.send_file", "os.remove",
              "os.unlink", "shutil.rmtree", "send_from_directory",
              "flask.send_from_directory"}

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


class _Function:
    def __init__(self, node: ast.FunctionDef):
        self.node = node
        self.params = [a.arg for a in node.args.posonlyargs + node.args.args]


class SecurityDetector:
    def __init__(self):
        self.issues: list[dict] = []
        self.flow_edges: list[dict] = []
        self._seen_issues: set = set()
        self._seen_edges: set = set()
        self.functions: dict[str, _Function] = {}
        self._summaries: dict[tuple, int] = {}
        self._in_progress: set = set()
        self._return_stack: list[list[int]] = []
        # provenance: which source labels (e.g. "request.args", "input()") reach a name
        self._prov: dict[str, set] = {}
        self._ret_prov: dict[str, set] = {}
        self._fn_stack: list[str] = []
        self._from_imports: dict[str, str] = {}  # local name -> "module.attr"
        self._module_aliases: dict[str, str] = {}  # "sp" -> "subprocess"

    # ------------------------------------------------------------ entry --
    def visit(self, tree):
        if not isinstance(tree, ast.Module):
            tree = ast.Module(body=[tree], type_ignores=[])
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, _Function(node))

        module_env: dict[str, int] = {}
        self._block(tree.body, module_env)

        # Analyse every function once with unknown parameters, so code that is
        # never called (e.g. a web handler) is still checked.
        for fn in list(self.functions.values()):
            self._call_function(fn, [UNKNOWN] * len(fn.params), module_env)

        self._drop_shadowed_risks()
        self.issues.sort(key=lambda i: (i["line"], i["type"]))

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

    def _sink(self, node, value, confirmed, risk, what, always_risky=False, label=None):
        """Report a sink according to the lattice value of its dangerous argument."""
        sink = f"{label or what} (line {node.lineno})"
        if value == TAINTED:
            self._add_issue(confirmed, node, f"Attacker-controlled input reaches {what}", "CRITICAL", 2,
                            taint="tainted", sources=sorted(self._expr_sources(node)), sink=sink)
            self._edge_to_sink(node, label or what)
        elif value == UNKNOWN:
            self._add_issue(risk, node, f"{what} with input of unverified origin", "HIGH",
                            taint="unknown", sources=[], sink=sink)
        elif always_risky:
            self._add_issue(risk, node, f"Use of {what} is dangerous; prefer a safer API", "HIGH",
                            taint="clean", sources=[], sink=sink)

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
                if isinstance(s, ast.ImportFrom) and s.module:
                    self._from_imports[a.asname or a.name] = f"{s.module}.{a.name}"
                elif isinstance(s, ast.Import) and a.asname:
                    self._module_aliases[a.asname] = a.name  # import subprocess as sp
            return

        if isinstance(s, ast.Assign):
            v = self._eval(s.value, env)
            self._check_secret_assign(s.targets, s.value)
            for t in s.targets:
                self._bind(t, v, env, s.value)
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
            if self._return_stack:
                self._return_stack[-1].append(v)
            if v == TAINTED and self._fn_stack and s.value is not None:
                self._current_env = env
                fn_name = self._fn_stack[-1]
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

    # ---------------------------------------------------------- guards --
    def _guards(self, test):
        """Return (names CLEAN when test is true, names CLEAN when test is false)."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            pos, neg = self._guards(test.operand)
            return neg, pos
        if isinstance(test, ast.BoolOp):
            parts = [self._guards(v) for v in test.values]
            if isinstance(test.op, ast.And):
                return set().union(*(p for p, _ in parts)), set()
            return set(), set().union(*(n for _, n in parts))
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
        if isinstance(node, ast.Attribute):
            name = dotted(node)
            if name and tuple(name.split(".")[:2]) in SOURCE_ATTRS:
                return ".".join(name.split(".")[:2])
            if isinstance(node.value, ast.Name) and node.value.id == "request" \
                    and node.attr in REQUEST_ATTRS:
                return f"request.{node.attr}"
        return None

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
            return max([self._eval(v, env) for v in node.values] or [CLEAN])
        if isinstance(node, ast.FormattedValue):
            return self._eval(node.value, env)
        if isinstance(node, ast.BinOp):
            return max(self._eval(node.left, env), self._eval(node.right, env))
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
            return self._eval(node.value, env)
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

        # Unknown callee: result is as tainted as anything that went in.
        return max([receiver, *args, *kwargs.values()] or [CLEAN])

    def _call_function(self, fn: _Function, arg_vals, outer_env) -> int:
        key = (fn.node.name, tuple(arg_vals))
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
        self._fn_stack.append(fn.node.name)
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
                # argument list: only the executable itself is dangerous
                exe = self._eval(cmd_node.elts[0], env)
                if exe == TAINTED:
                    self._sink(node, exe, "CommandInjection", "OSCommand", f"{name}() executable")
            elif cmd_node is not None and first == TAINTED:
                self._sink(node, first, "CommandInjection", "OSCommand", f"{name}()")

        elif isinstance(node.func, ast.Attribute) and short in SQL_METHODS and node.args:
            q = node.args[0]
            if not isinstance(q, ast.Constant):
                self._sink(node, first, "SQLInjection", "SQLInjectionRisk", f"SQL {short}()")
        elif name in ("text", "sqlalchemy.text") and node.args and not isinstance(node.args[0], ast.Constant):
            self._sink(node, first, "SQLInjection", "SQLInjectionRisk", "sqlalchemy text()")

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
