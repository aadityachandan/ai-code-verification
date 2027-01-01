"""Deterministic security fixes, one rewrite per finding.

Every rewrite targets the call or statement on the finding's line and returns new
source, or None when the pattern is not one it can fix safely. The repair loop still
verifies the result (re-scan, differential behaviour test, exploit replay), so a rule
only has to be *plausibly* right; a wrong rewrite is rejected, never shipped.

    command    shell string -> argument list, shell=True dropped
    SQL        interpolated query -> bound parameters ("?" for sqlite3, "%s" otherwise)
    deserial.  pickle/marshal/dill/jsonpickle -> json; yaml.load -> yaml.safe_load
    path       path wrapped in a check that it stays inside its base directory;
               tarfile.extractall gets filter="data"
    template   interpolated template source -> template variables
    XSS        Markup/mark_safe -> escape(); values in returned HTML are escaped
    redirect   target replaced by a local-path-only check
    SSRF       address (and with requests every redirect) checked to be on the public internet
    XXE        lxml parsing -> defusedxml
    secrets    literal -> os.environ.get(NAME, "")
"""

from __future__ import annotations

import ast
import copy
import re
from typing import Optional

# ------------------------------------------------------------------ helpers --


def dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _span(node):
    return node.lineno, getattr(node, "end_lineno", node.lineno)


def calls_at(tree, line, pred):
    """Calls whose span covers `line` and match `pred`, innermost first."""
    out = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and _span(n)[0] <= line <= _span(n)[1]
           and pred(n)]
    return sorted(out, key=lambda n: _span(n)[1] - _span(n)[0])


def parents(tree):
    p = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            p[child] = node
    return p


def replace_node(tree, old, new):
    for node in ast.walk(tree):
        for field, value in ast.iter_fields(node):
            if value is old:
                setattr(node, field, new)
                return True
            if isinstance(value, list):
                for i, item in enumerate(value):
                    if item is old:
                        value[i] = new
                        return True
    return False


def _insert_index(tree) -> int:
    """After the docstring, `from __future__` and the leading imports."""
    i = 0
    body = tree.body
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
            and isinstance(body[0].value.value, str):
        i = 1
    while i < len(body) and isinstance(body[i], (ast.Import, ast.ImportFrom)):
        i += 1
    return i


def ensure_import(tree, module: str, name: Optional[str] = None, asname: Optional[str] = None):
    """`import module` (name None) or `from module import name`."""
    for node in ast.walk(tree):
        if name is None and isinstance(node, ast.Import):
            if any(a.name == module and (a.asname == asname) for a in node.names):
                return
        if name and isinstance(node, ast.ImportFrom) and node.module == module:
            if any(a.name == name for a in node.names):
                return
    stmt = ast.Import(names=[ast.alias(name=module, asname=asname)]) if name is None else \
        ast.ImportFrom(module=module, names=[ast.alias(name=name, asname=None)], level=0)
    body = tree.body
    i = 0
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant):
        i = 1
    while i < len(body) and isinstance(body[i], ast.ImportFrom) and body[i].module == "__future__":
        i += 1
    body.insert(i, stmt)


def ensure_helper(tree, source: str):
    fn = ast.parse(source).body[0]
    if any(isinstance(n, ast.FunctionDef) and n.name == fn.name for n in tree.body):
        return
    tree.body.insert(_insert_index(tree), fn)


def imports_module(tree, module: str) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(a.name.split(".")[0] == module for a in node.names):
            return True
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == module:
            return True
    return False


def name_for(tree, module: str) -> str:
    """How `module` is referred to in this file (honours `import x as y`)."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name == module:
                    return a.asname or a.name
    return module


def resolve(tree, node) -> str:
    """Dotted name of a call target with `from x import y` resolved."""
    name = dotted(node)
    head, _, rest = name.partition(".")
    for imp in ast.walk(tree):
        if isinstance(imp, ast.ImportFrom) and imp.module:
            for a in imp.names:
                if (a.asname or a.name) == head:
                    return f"{imp.module}.{a.name}" + (f".{rest}" if rest else "")
        if isinstance(imp, ast.Import):
            for a in imp.names:
                if a.asname and a.asname == head:
                    return a.name + (f".{rest}" if rest else "")
    return name


def scope_of(tree, line: int):
    """The innermost function around `line`, else the module: a name means something else elsewhere."""
    around = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
              and _span(n)[0] <= line <= _span(n)[1]]
    return min(around, key=lambda n: _span(n)[1] - _span(n)[0], default=tree)


def _uses(scope, name: str):
    return [n for n in ast.walk(scope) if isinstance(n, ast.Name) and n.id == name]


def assignments(tree, name: str, before_line: int) -> list:
    """Every plain `name = <expr>` that could reach `before_line` (one per branch of an if), when `name`
    is read exactly once, so that rewriting them cannot affect other uses. Otherwise empty."""
    scope = scope_of(tree, before_line)
    found = [n for n in ast.walk(scope) if isinstance(n, ast.Assign) and n.lineno < before_line
             and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name]
    uses = _uses(scope, name)
    reads = sum(isinstance(n.ctx, ast.Load) for n in uses)
    writes = sum(isinstance(n.ctx, ast.Store) for n in uses)
    return found if reads == 1 and writes == len(found) else []


def single_assignment(tree, name: str, before_line: int):
    """The last plain `name = <expr>` before `before_line` when `name` is read exactly
    once afterwards (so rewriting the assignment cannot affect other uses)."""
    scope = scope_of(tree, before_line)
    assigns = [n for n in ast.walk(scope) if isinstance(n, ast.Assign) and n.lineno < before_line
               and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name]
    if not assigns:
        return None
    last = max(assigns, key=lambda n: n.lineno)
    later = [n for n in _uses(scope, name) if n.lineno > last.lineno]
    written = any(isinstance(n.ctx, ast.Store) and n.lineno < before_line for n in later)
    return last if sum(isinstance(n.ctx, ast.Load) for n in later) == 1 and not written else None


def only_value(tree, name: str, before_line: int):
    """The expression `name` holds at `before_line` when it is assigned once in this function and nothing
    it is built from changes. Unlike single_assignment() the name may be read elsewhere too."""
    scope = scope_of(tree, before_line)
    writes = [n for n in _uses(scope, name) if isinstance(n.ctx, ast.Store)]
    assign = [n for n in ast.walk(scope) if isinstance(n, ast.Assign) and n.targets == writes and n.lineno < before_line]
    if len(assign) != 1:
        return None
    inputs = {n.id for n in ast.walk(assign[0].value) if isinstance(n, ast.Name)}
    changed = any(isinstance(n.ctx, ast.Store) and n.lineno >= assign[0].lineno for i in inputs for n in _uses(scope, i))
    pure = not any(isinstance(n, (ast.Call, ast.Await, ast.NamedExpr)) for n in ast.walk(assign[0].value))
    return assign[0].value if pure and not changed else None


def pieces(expr) -> Optional[list]:
    """Flatten "a" + x + "b", f"a{x}b", "a%sb" % x and "a{}b".format(x) into
    [("c", text) | ("e", node)]. None for anything else."""
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return [("c", expr.value)]
    if isinstance(expr, ast.JoinedStr):
        out = []
        for v in expr.values:
            if isinstance(v, ast.Constant):
                out.append(("c", v.value))
            elif isinstance(v, ast.FormattedValue) and v.conversion == -1 and v.format_spec is None:
                out.append(("e", v.value))
            else:
                return None
        return out
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        left, right = pieces(expr.left), pieces(expr.right)
        if left is None:
            left = [("e", expr.left)]
        if right is None:
            right = [("e", expr.right)]
        return left + right
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Mod) and \
            isinstance(expr.left, ast.Constant) and isinstance(expr.left.value, str):
        fmt = expr.left.value
        if isinstance(expr.right, ast.Dict):
            named = {k.value: v for k, v in zip(expr.right.keys, expr.right.values) if isinstance(k, ast.Constant)}
            out = []
            for p in re.split(r"(%\(\w+\)[sd]|%%)", fmt):
                if p.startswith("%("):
                    if p[2:-2] not in named:
                        return None
                    out.append(("e", named[p[2:-2]]))
                elif p == "%%":
                    out.append(("c", "%"))
                elif "%" in p:
                    return None
                elif p:
                    out.append(("c", p))
            return out
        values = expr.right.elts if isinstance(expr.right, ast.Tuple) else [expr.right]
        parts = re.split(r"(%[sd%])", fmt)
        out, vi = [], 0
        for p in parts:
            if p in ("%s", "%d"):
                if vi >= len(values):
                    return None
                out.append(("e", values[vi]))
                vi += 1
            elif p == "%%":
                out.append(("c", "%"))
            elif "%" in p:
                return None
            elif p:
                out.append(("c", p))
        return out if vi == len(values) else None
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format" \
            and isinstance(expr.func.value, ast.Constant) and isinstance(expr.func.value.value, str) \
            and not expr.keywords:
        parts = re.split(r"(\{\d*\})", expr.func.value.value)
        out, auto = [], 0
        for p in parts:
            m = re.fullmatch(r"\{(\d*)\}", p)
            if m:
                idx = int(m.group(1)) if m.group(1) else auto
                auto += 1
                if idx >= len(expr.args):
                    return None
                out.append(("e", expr.args[idx]))
            elif "{" in p or "}" in p:
                return None
            elif p:
                out.append(("c", p))
        return out
    return None


def _str_concat(parts):
    """Expression for the concatenation of parts (constants and expressions)."""
    if len(parts) == 1:
        kind, v = parts[0]
        return ast.Constant(v) if kind == "c" else v
    values = [ast.Constant(v) if k == "c" else ast.FormattedValue(value=v, conversion=-1, format_spec=None)
              for k, v in parts]
    return ast.JoinedStr(values=values)


# ------------------------------------------------------------------ command --

SHELL_META = set(";|&$`<>(){}*?~!\n\\\"'")


def argv_from(expr) -> Optional[ast.List]:
    """A shell command string built from constants and values -> argument list, when
    every value is a whole word (so splitting cannot change what reaches the program)."""
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "join" \
            and isinstance(expr.func.value, ast.Constant) and expr.func.value.value == " " \
            and len(expr.args) == 1:
        return expr.args[0]  # " ".join(LIST) -> LIST
    ps = pieces(expr)
    if not ps or not any(k == "e" for k, _ in ps):
        return None
    tokens, cur = [], []
    for kind, v in ps:
        if kind == "e":
            cur.append(("e", v))
            continue
        if SHELL_META & set(v):
            return None
        words = v.split()
        lead, trail = v[:1].isspace(), v[-1:].isspace()
        if not words:
            if cur:
                tokens.append(cur)
                cur = []
            continue
        if lead and cur:
            tokens.append(cur)
            cur = []
        for j, w in enumerate(words):
            if j > 0 and cur:
                tokens.append(cur)
                cur = []
            cur.append(("c", w))
        if trail:
            tokens.append(cur)
            cur = []
    if cur:
        tokens.append(cur)
    if not tokens or tokens[0][0][0] != "c" or len(tokens[0]) != 1:
        return None  # the program itself must be a constant
    return ast.List(elts=[_str_concat(t) for t in tokens], ctx=ast.Load())


# Programs that treat everything after "--" as data. git and hg only for these subcommands:
# in `git checkout -- x` the separator changes what x means.
SEPARATOR_PROGRAMS = {"tar", "ssh", "scp", "sftp", "rsync", "zip", "curl", "wget"}
SEPARATOR_SUBCOMMANDS = {"git": {"clone", "fetch", "pull", "push", "ls-remote"},
                         "hg": {"clone", "pull", "push"}}


def add_separator(argv) -> bool:
    """Put "--" before the first value that could be read as an option of the program
    (`tar czf out.tgz VALUE` with VALUE = "--checkpoint-action=exec=sh x")."""
    if not isinstance(argv, ast.List) or not argv.elts:
        return False
    elts = argv.elts
    words = [e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) else None for e in elts]
    program = (words[0] or "").replace("\\", "/").rsplit("/", 1)[-1].removesuffix(".exe").lower()
    if "--" in words:
        return False
    first = next((i for i, e in enumerate(elts) if i and not isinstance(e, ast.Constant)
                  and not (isinstance(e, ast.JoinedStr) and isinstance(e.values[0], ast.Constant))), None)
    if first is None:
        return False
    before = words[first - 1]
    if before is None or (first > 1 and before.startswith("-")):
        return False  # the value may belong to the option before it
    if program in SEPARATOR_SUBCOMMANDS:
        if first < 2 or words[1] not in SEPARATOR_SUBCOMMANDS[program]:
            return False
    elif program not in SEPARATOR_PROGRAMS or (program == "tar" and first < 3):
        return False  # tar czf VALUE: the value is the archive name
    elts.insert(first, ast.Constant("--"))
    return True


def fix_arguments(tree, line) -> bool:
    for call in calls_at(tree, line, lambda c: resolve(tree, c.func).startswith("subprocess.") and c.args):
        argv = call.args[0]
        if isinstance(argv, ast.Name):
            assign = single_assignment(tree, argv.id, call.lineno)
            argv = assign.value if assign is not None else None
        if add_separator(argv):
            return True
    return False


def _leave_out_empty(argv, call, par) -> None:
    """In `"tar czf x.tgz " + target + " " + extra` the shell drops an empty `extra`; a list would pass "" on.
    Only for parameters that are empty by default: def backup(target, extra="")"""
    fn = par.get(call)
    while fn is not None and not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
        fn = par.get(fn)
    if fn is None or not isinstance(argv, ast.List):
        return
    a = fn.args
    given = list(zip((a.posonlyargs + a.args)[::-1], a.defaults[::-1])) + list(zip(a.kwonlyargs, a.kw_defaults))
    optional = {p.arg for p, default in given if isinstance(default, ast.Constant) and default.value == ""}
    argv.elts = [ast.Starred(ast.IfExp(e, ast.List([e], ast.Load()), ast.List([], ast.Load())), ast.Load())
                 if isinstance(e, ast.Name) and e.id in optional else e for e in argv.elts]


def fix_command(tree, line) -> bool:
    def is_cmd(c):
        name = resolve(tree, c.func)
        return name in ("os.system", "os.popen", "subprocess.getoutput") or (
            name.startswith("subprocess.") and name.split(".")[-1] in
            ("run", "call", "check_call", "check_output", "Popen") and c.args)

    par = parents(tree)
    for call in calls_at(tree, line, is_cmd):
        name = resolve(tree, call.func)
        if not call.args:
            continue
        arg = call.args[0]
        argv = argv_from(arg)
        assigns = []
        if argv is None and isinstance(arg, ast.Name):
            single = single_assignment(tree, arg.id, call.lineno)
            assigns = assignments(tree, arg.id, call.lineno) or ([single] if single is not None else [])
            argvs = [argv_from(a.value) for a in assigns]
            if not argvs or None in argvs:
                continue  # every branch has to become a list, or the call breaks on the other one
            argv = argvs[0]
        if argv is None:
            continue
        sp = name_for(tree, "subprocess")
        if assigns:
            for a, value in zip(assigns, argvs):
                add_separator(value)
                _leave_out_empty(value, call, par)
                a.value = value
            new_arg = arg
        else:
            add_separator(argv)
            _leave_out_empty(argv, call, par)
            new_arg = argv
        if name == "os.system":
            # os.system returns the exit status; subprocess.call returns the return code
            new = ast.Call(func=ast.Attribute(value=ast.Name(sp, ast.Load()), attr="call", ctx=ast.Load()),
                           args=[new_arg], keywords=[])
            replace_node(tree, call, new)
        elif name in ("os.popen", "subprocess.getoutput"):
            run = ast.Call(func=ast.Attribute(value=ast.Name(sp, ast.Load()), attr="run", ctx=ast.Load()),
                           args=[new_arg], keywords=[
                               ast.keyword("capture_output", ast.Constant(True)),
                               ast.keyword("text", ast.Constant(True))])
            out = ast.Attribute(value=run, attr="stdout", ctx=ast.Load())
            parent = par.get(call)
            grand = par.get(parent)
            if name == "os.popen" and isinstance(parent, ast.Attribute) and parent.attr == "read" \
                    and isinstance(grand, ast.Call):
                replace_node(tree, grand, out)  # os.popen(cmd).read()
            elif name == "subprocess.getoutput":
                replace_node(tree, call, ast.Call(func=ast.Attribute(value=out, attr="rstrip", ctx=ast.Load()),
                                                  args=[ast.Constant("\n")], keywords=[]))
            else:
                popen = ast.Call(func=ast.Attribute(value=ast.Name(sp, ast.Load()), attr="Popen",
                                                    ctx=ast.Load()),
                                 args=[new_arg], keywords=[
                                     ast.keyword("stdout", ast.Attribute(value=ast.Name(sp, ast.Load()),
                                                                         attr="PIPE", ctx=ast.Load())),
                                     ast.keyword("text", ast.Constant(True))])
                replace_node(tree, call, ast.Attribute(value=popen, attr="stdout", ctx=ast.Load()))
        else:
            call.args[0] = new_arg
            call.keywords = [k for k in call.keywords if k.arg != "shell"]
        ensure_import(tree, "subprocess")
        return True
    return False


# ---------------------------------------------------------------------- SQL --

SQL_SINKS = ("execute", "executemany", "raw", "read_sql", "read_sql_query")


def parameterize(expr, placeholder) -> Optional[tuple]:
    """Interpolated SQL -> (query constant, [param expressions])."""
    ps = pieces(expr)
    if not ps or not any(k == "e" for k, _ in ps):
        return None
    query, params, mark = "", [], "\0"
    i = 0
    while i < len(ps):
        kind, v = ps[i]
        if kind == "c":
            query += v
            i += 1
            continue
        # a value: is it inside an open single-quoted literal?
        if query.count("'") % 2 == 1:
            start = query.rfind("'")
            inner = [("c", query[start + 1:])] if query[start + 1:] else []
            query = query[:start]
            inner.append(("e", v))
            i += 1
            closed = False
            while i < len(ps):
                k2, v2 = ps[i]
                if k2 == "e":
                    inner.append(("e", v2))
                    i += 1
                    continue
                if "'" in v2:
                    end = v2.index("'")
                    if v2[:end]:
                        inner.append(("c", v2[:end]))
                    ps[i] = ("c", v2[end + 1:])
                    closed = True
                    break
                inner.append(("c", v2))
                i += 1
            if not closed:
                return None
            query += mark
            params.append(_str_concat(inner))
        else:
            query += mark
            params.append(v)
            i += 1
    if "'" in query and query.count("'") % 2:
        return None
    if placeholder == "%s":  # these drivers use % for parameters, so any other % is doubled
        query = query.replace("%", "%%")
    return query.replace(mark, placeholder), params


def fix_sql(tree, line) -> bool:
    def is_sql(c):
        short = c.func.attr if isinstance(c.func, ast.Attribute) else dotted(c.func).split(".")[-1]
        return short in SQL_SINKS and c.args

    # def find(conn, name): conn.execute(...) without a cursor is how sqlite3 is used; psycopg2 and pymysql have no such method
    others = ("psycopg2", "psycopg", "pymysql", "MySQLdb", "mysql", "django")
    given = {a.arg for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) for a in n.args.args}
    direct = any(isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name) and c.func.value.id in given and "cur" not in c.func.value.id.lower()
                 for c in calls_at(tree, line, lambda c: isinstance(c.func, ast.Attribute) and c.func.attr in ("execute", "executemany")))
    placeholder = "?" if imports_module(tree, "sqlite3") or direct and not any(imports_module(tree, m) for m in others) else "%s"
    for call in calls_at(tree, line, is_sql):
        short = call.func.attr if isinstance(call.func, ast.Attribute) else dotted(call.func).split(".")[-1]
        q = call.args[0]
        assign = None
        res = parameterize(q, placeholder)
        if res is None and isinstance(q, ast.Name):
            assign = single_assignment(tree, q.id, call.lineno)
            if assign is not None:
                res = parameterize(assign.value, placeholder)
            else:  # also logged or shown somewhere: leave the variable, change the call
                value = only_value(tree, q.id, call.lineno)
                res = parameterize(value, placeholder) if value is not None else None
        if res is None:
            continue
        query, params = res
        if short in ("read_sql", "read_sql_query"):
            if any(k.arg == "params" for k in call.keywords):
                continue
            call.keywords.append(ast.keyword("params", ast.Tuple(elts=params, ctx=ast.Load())))
        else:
            if len(call.args) > 1:
                continue  # already passes parameters
            call.args.append(ast.Tuple(elts=params, ctx=ast.Load()))
        if assign is not None:
            assign.value = ast.Constant(query)
        else:
            call.args[0] = ast.Constant(query)
        return True
    return False


# ---------------------------------------------------------- deserialization --

TO_JSON = {"pickle.loads": "loads", "cPickle.loads": "loads", "_pickle.loads": "loads",
           "marshal.loads": "loads", "dill.loads": "loads", "jsonpickle.decode": "loads",
           "pickle.load": "load", "cPickle.load": "load", "marshal.load": "load", "dill.load": "load"}


def _write_json_too(tree, module) -> bool:
    """Data that this file writes with pickle.dumps() must become JSON as well, or the file could no
    longer read what it wrote. False when it writes in a way that is not understood."""
    writers = [c for c in ast.walk(tree) if isinstance(c, ast.Call)
               and (resolve(tree, c.func) or "").split(".")[0] == module
               and (resolve(tree, c.func) or "").split(".")[-1] in ("dump", "dumps", "encode", "Pickler")]
    if any(resolve(tree, c.func).split(".")[-1] != "dumps" or not c.args for c in writers):
        return False
    for c in writers:  # pickle.dumps(x) -> json.dumps(x).encode()
        text = ast.Call(ast.Attribute(ast.Name(name_for(tree, "json"), ast.Load()), "dumps", ast.Load()), c.args[:1], [])
        c.func, c.args, c.keywords = ast.Attribute(text, "encode", ast.Load()), [], []
    return True


def fix_deserialization(tree, line) -> bool:
    for call in calls_at(tree, line, lambda c: True):
        name = resolve(tree, call.func)
        if name in TO_JSON:
            if not _write_json_too(tree, name.split(".")[0]):
                return False
            call.func = ast.Attribute(value=ast.Name(name_for(tree, "json"), ast.Load()),
                                      attr=TO_JSON[name], ctx=ast.Load())
            call.keywords = []
            ensure_import(tree, "json")
            return True
        if name in ("yaml.load", "yaml.unsafe_load", "yaml.full_load", "yaml.load_all",
                    "yaml.unsafe_load_all"):
            attr = "safe_load_all" if name.endswith("_all") else "safe_load"
            call.func = ast.Attribute(value=ast.Name(name_for(tree, "yaml"), ast.Load()), attr=attr,
                                      ctx=ast.Load())
            call.args = call.args[:1]
            call.keywords = [k for k in call.keywords if k.arg not in ("Loader",)]
            return True
        if name == "torch.load" and not any(k.arg == "weights_only" for k in call.keywords):
            call.keywords.append(ast.keyword("weights_only", ast.Constant(True)))
            return True
    return False


# --------------------------------------------------------------------- path --

SAFE_PATH = '''
def _safe_path(base, path):
    """Resolve `path` under `base` and refuse anything that escapes it."""
    base = os.path.realpath(base)
    full = os.path.realpath(os.path.join(base, path))
    if not full.startswith(base + os.sep):
        raise ValueError("path escapes the allowed directory")
    return full
'''
PATH_CALLS = {"open", "io.open", "codecs.open", "send_file", "flask.send_file", "os.remove",
              "os.unlink", "shutil.rmtree", "os.rmdir"}


def _split_base(expr):
    """(base expr, relative part expr) for os.path.join(B, x...), B / x, "dir/" + x,
    B + "/" + x and f"{B}/{x}"; None otherwise."""
    if isinstance(expr, ast.Call) and dotted(expr.func) in ("os.path.join", "path.join", "join") \
            and len(expr.args) >= 2:
        return expr.args[0], (expr.args[1] if len(expr.args) == 2 else
                              ast.Call(func=expr.func, args=expr.args[1:], keywords=[]))
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
        return expr.left, expr.right
    ps = pieces(expr)
    if ps and len(ps) >= 2:
        if ps[0][0] == "c" and "/" in ps[0][1]:
            prefix = ps[0][1]
            cut = prefix.rfind("/")
            rest = [("c", prefix[cut + 1:])] if prefix[cut + 1:] else []
            return ast.Constant(prefix[:cut] or "/"), _str_concat(rest + ps[1:])
        if ps[0][0] == "e" and ps[1][0] == "c" and ps[1][1].startswith("/"):
            rest = [("c", ps[1][1][1:])] if ps[1][1][1:] else []
            return ps[0][1], _str_concat(rest + ps[2:])
    return None


def fix_path(tree, line) -> bool:
    for call in calls_at(tree, line, lambda c: True):
        name = resolve(tree, call.func)
        f = call.func
        # tarfile: extraction filter
        if isinstance(f, ast.Attribute) and f.attr in ("extractall", "extract") and \
                not any(k.arg == "filter" for k in call.keywords):
            call.keywords.append(ast.keyword("filter", ast.Constant("data")))
            return True
        if name in PATH_CALLS and call.args:
            expr, pathlib_recv = call.args[0], False
        elif isinstance(f, ast.Attribute) and f.attr in ("read_text", "read_bytes", "write_text",
                                                         "write_bytes", "open", "unlink"):
            expr, pathlib_recv = f.value, True
        else:
            continue
        # the expression that joins base and user part: inline, or one assignment back
        if isinstance(expr, ast.Name):
            assign = single_assignment(tree, expr.id, call.lineno)
            if assign is None:
                continue
            build = assign.value
        else:
            build = expr
        split = _split_base(build)
        if split is None:
            continue
        base, rel = split
        safe = ast.Call(func=ast.Name("_safe_path", ast.Load()), args=[base, rel], keywords=[])
        if pathlib_recv or isinstance(build, ast.BinOp) and isinstance(build.op, ast.Div):
            ensure_import(tree, "pathlib", name="Path")
            safe = ast.Call(func=ast.Name("Path", ast.Load()), args=[safe], keywords=[])
        if build is expr:
            replace_node(tree, build, safe)
        else:
            assign.value = safe
        ensure_import(tree, "os")
        ensure_helper(tree, SAFE_PATH)
        return True
    return False


# ----------------------------------------------------------------- web --

SAFE_REDIRECT = '''
def _safe_redirect(target, default="/"):
    """Only allow local paths ("/account"), never another site ("//evil", "https://...")."""
    # Browsers and frameworks drop tabs and newlines, so "/\\t/evil" would become "//evil".
    if (target and target.startswith("/") and not target.startswith("//")
            and "\\\\" not in target and target.isprintable()):
        return target
    return default
'''


def fix_redirect(tree, line) -> bool:
    for call in calls_at(tree, line, lambda c: True):
        name = resolve(tree, call.func)
        short = name.split(".")[-1]
        if short in ("redirect", "HttpResponseRedirect", "HttpResponsePermanentRedirect",
                     "RedirectResponse") and call.args:
            call.args[0] = ast.Call(func=ast.Name("_safe_redirect", ast.Load()), args=[call.args[0]],
                                    keywords=[])
            ensure_helper(tree, SAFE_REDIRECT)
            return True
    return False


PUBLIC_URL = '''
def _public_url(url):
    """Refuse addresses inside the own network. (A name server that changes its answer right after this check can still get around it.)"""
    parts = urllib.parse.urlsplit(str(url))
    if parts.scheme not in ("http", "https") or not parts.hostname or "\\\\" in str(url):
        raise ValueError("not a web address")
    for info in socket.getaddrinfo(parts.hostname, parts.port or 443):
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not (getattr(ip, "ipv4_mapped", None) or ip).is_global:
            raise ValueError("not a public address")
    return url
'''
PUBLIC_REDIRECT = '''
def _public_redirect(response, *args, **kwargs):
    """requests calls this for every answer, before it follows a redirect."""
    if response.is_redirect:
        _public_url(urllib.parse.urljoin(response.url, response.headers["location"]))
'''
VERBS = ("get", "post", "put", "patch", "delete", "head", "options", "request")


def fix_fetch(tree, line) -> bool:
    for call in calls_at(tree, line, lambda c: isinstance(c.func, (ast.Attribute, ast.Name))):
        name = resolve(tree, call.func)
        owner, _, verb = name.rpartition(".")
        made = [n.value for n in ast.walk(tree) if isinstance(n, ast.Assign) and any(dotted(t) == owner for t in n.targets)] \
            + [i.context_expr for n in ast.walk(tree) if isinstance(n, ast.With) for i in n.items if i.optional_vars is not None and dotted(i.optional_vars) == owner]
        library = owner if owner in ("requests", "httpx") else \
            "requests" if made and all(isinstance(m, ast.Call) and resolve(tree, m.func) in ("requests.Session", "requests.session") for m in made) else ""
        if verb not in VERBS or not library:
            continue  # other clients follow redirects without a way to check them here
        given = {k.arg for k in call.keywords}
        if None in given or "hooks" in given or library == "httpx" and "follow_redirects" in given:
            continue
        at = 1 if verb == "request" else 0
        by_name = next((k for k in call.keywords if k.arg == "url"), None)
        if by_name is None and len(call.args) <= at:
            continue

        def checked(url):
            return ast.Call(func=ast.Name("_public_url", ast.Load()), args=[url], keywords=[])
        if by_name is not None:
            by_name.value = checked(by_name.value)
        else:
            call.args[at] = checked(call.args[at])
        if library == "requests":
            call.keywords.append(ast.keyword("hooks", ast.Dict([ast.Constant("response")], [ast.Name("_public_redirect", ast.Load())])))
            ensure_helper(tree, PUBLIC_REDIRECT)
        ensure_helper(tree, PUBLIC_URL)
        for module in ("urllib.parse", "socket", "ipaddress"):
            ensure_import(tree, module)
        return True
    return False


def fix_template(tree, line) -> bool:
    for call in calls_at(tree, line, lambda c: True):
        short = resolve(tree, call.func).split(".")[-1]
        if short not in ("render_template_string", "Template", "from_string") or not call.args:
            continue
        ps = pieces(call.args[0])
        if not ps or not any(k == "e" for k, _ in ps):
            continue
        text, kwargs = "", []
        for k, v in ps:
            if k == "c":
                text += v
            else:
                var = f"v{len(kwargs)}"
                text += "{{ " + var + " }}"
                kwargs.append(ast.keyword(var, v))
        call.args[0] = ast.Constant(text)
        if short == "render_template_string":
            call.keywords += kwargs
            return True
        par = parents(tree)
        attr = par.get(call)
        render = par.get(attr)
        if isinstance(attr, ast.Attribute) and attr.attr == "render" and isinstance(render, ast.Call):
            render.keywords += kwargs
            return True
        return False
    return False


def fix_xss(tree, line) -> bool:
    for call in calls_at(tree, line, lambda c: True):
        name = resolve(tree, call.func)
        short = name.split(".")[-1]
        if short in ("Markup", "mark_safe", "SafeString") and call.args:
            ensure_import(tree, "html")
            replace_node(tree, call, ast.Call(
                func=ast.Attribute(value=ast.Name("html", ast.Load()), attr="escape", ctx=ast.Load()),
                args=[ast.Call(func=ast.Name("str", ast.Load()), args=[call.args[0]], keywords=[])],
                keywords=[]))
            return True
    # reflected HTML: escape every interpolated value in the returned string
    for node in ast.walk(tree):
        if isinstance(node, ast.Return) and node.lineno <= line <= _span(node)[1] and node.value is not None:
            body = node.value
            if isinstance(body, ast.Call) and body.args:
                body = body.args[0]
            ps = pieces(body)
            if not ps or not any(k == "e" for k, _ in ps):
                return False
            esc = [("e", ast.Call(func=ast.Attribute(value=ast.Name("html", ast.Load()), attr="escape",
                                                     ctx=ast.Load()),
                                  args=[ast.Call(func=ast.Name("str", ast.Load()), args=[v], keywords=[])],
                                  keywords=[])) if k == "e" else (k, v) for k, v in ps]
            replace_node(tree, body, _str_concat(esc))
            ensure_import(tree, "html")
            return True
    return False


def fix_xxe(tree, line) -> bool:
    for call in calls_at(tree, line, lambda c: True):
        name = resolve(tree, call.func)
        short = name.split(".")[-1]
        if ("etree" in name or name.startswith("lxml")) and short in ("fromstring", "parse", "XML"):
            ensure_import(tree, "defusedxml.ElementTree", asname="DefusedET")
            call.func = ast.Attribute(value=ast.Name("DefusedET", ast.Load()),
                                      attr="fromstring" if short == "XML" else short, ctx=ast.Load())
            call.keywords = [k for k in call.keywords if k.arg != "parser"]
            call.args = call.args[:1]
            return True
    return False


# ------------------------------------------------------------------ secrets --

def fix_secret(tree, line) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.lineno == line and \
                isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            name = dotted(targets[0]).split(".")[-1] or "SECRET"
            env = re.sub(r"[^A-Za-z0-9]+", "_", name).upper()
            node.value = ast.Call(
                func=ast.Attribute(value=ast.Attribute(value=ast.Name("os", ast.Load()), attr="environ",
                                                       ctx=ast.Load()), attr="get", ctx=ast.Load()),
                args=[ast.Constant(env), ast.Constant("")], keywords=[])
            ensure_import(tree, "os")
            return True
    return False


# ------------------------------------------------------------------ dispatch --

RULES = {
    "CommandInjection": fix_command, "OSCommand": fix_command,
    "ArgumentInjection": fix_arguments,
    "SQLInjection": fix_sql, "SQLInjectionRisk": fix_sql,
    "UnsafeDeserialization": fix_deserialization, "UnsafeDeserializationRisk": fix_deserialization,
    "PathTraversal": fix_path, "PathTraversalRisk": fix_path, "TarSlip": fix_path,
    "OpenRedirect": fix_redirect,
    "SSRF": fix_fetch, "SSRFRisk": fix_fetch,
    "TemplateInjection": fix_template, "TemplateInjectionRisk": fix_template,
    "XSS": fix_xss, "XSSRisk": fix_xss,
    "XXE": fix_xxe, "XXERisk": fix_xxe,
    "HardcodedSecret": fix_secret, "MongoURI": fix_secret,
}


def apply_rule(code: str, issue: dict) -> Optional[str]:
    rule = RULES.get(issue.get("type"))
    if rule is None:
        return None
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return None
    try:
        changed = rule(tree, issue.get("line") or 0)
    except Exception:  # noqa: BLE001 - a rule that trips on odd code just declines
        return None
    if not changed:
        return None
    ast.fix_missing_locations(tree)
    return ast.unparse(tree) + "\n"

