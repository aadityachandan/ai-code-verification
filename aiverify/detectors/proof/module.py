"""What a file defines: its functions, its imports, and names that never change."""

from __future__ import annotations

import ast
import builtins
from collections import Counter

from aiverify.detectors.taint.syntax import dotted, walk

READS = {"get", "keys", "values", "items", "index", "count", "copy", "union", "issuperset", "issubset", "difference",
         "intersection", "isdisjoint"}
READERS = {"set", "frozenset", "sorted", "len", "tuple", "list", "any", "all", "isinstance", "str", "dict", "enumerate"}
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


CHECKS = {"isalnum", "isalpha", "isdigit", "isdecimal", "isnumeric", "isidentifier", "isprintable", "isascii", "islower", "isupper",
          "startswith", "endswith", "replace", "translate", "split", "rsplit", "partition", "splitlines", "join", "strip",
          "match", "fullmatch", "search", "sub", "findall", "group", "groups", "issubset", "issuperset", "isdisjoint", "get",
          "hexdigest", "basename", "quote", "escape", "secure_filename", "set", "all", "any", "int", "isinstance", "frozenset", "UUID",
          "uuid4", "uuid1", "token_hex", "getpid", "IPv4Address"}


def is_checked(body, target, functions) -> bool:
    """Does anything look at, or change, a string that ends up in `target`? If not, no proof is possible
    and the paths need not be followed."""
    nodes = [n for statement in body for n in walk(statement)]
    names, before = {n.id for n in walk(target) if isinstance(n, ast.Name)}, None
    while before != len(names):  # and everything these names are made of
        before = len(names)
        for n in nodes:
            targets = n.targets if isinstance(n, ast.Assign) else [n.target] if isinstance(
                n, (ast.AugAssign, ast.AnnAssign, ast.For, ast.AsyncFor, ast.NamedExpr, ast.comprehension)) else []
            if any(isinstance(t, ast.Name) and t.id in names for x in targets for t in walk(x)):
                source = n.iter if isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)) else n.value
                names.update(t.id for t in walk(source or target) if isinstance(t, ast.Name))
    inside = {id(n) for n in walk(target)}
    for n in nodes:
        if isinstance(n, ast.Call):
            name = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
            looks = name in CHECKS or name in functions
        elif isinstance(n, ast.Compare):
            looks = isinstance(n.ops[0], (ast.In, ast.NotIn, ast.Eq, ast.NotEq))
        elif isinstance(n, (ast.For, ast.AsyncFor)):  # for c in name: ...
            if any(isinstance(x, ast.Name) and x.id in names for x in walk(n.iter)):
                return True
            continue
        elif isinstance(n, ast.Attribute):  # Path(x).name
            looks = n.attr in ("name", "stem", "suffix")
        elif isinstance(n, ast.BinOp):
            looks = isinstance(n.op, ast.Mod) and isinstance(n.left, ast.Constant) and "%d" in str(n.left.value)
        else:
            looks = isinstance(n, (ast.Subscript, ast.IfExp)) and not isinstance(getattr(n, "slice", None), ast.Constant)
        if looks and (id(n) in inside or any(isinstance(x, ast.Name) and x.id in names for x in walk(n))):
            return True
    return False


class Module:
    def __init__(self, tree: ast.Module):
        self.tree = tree
        defs = Counter(n.name for n in tree.body if isinstance(n, FUNCTIONS))
        self.functions = {n.name: n for n in tree.body if isinstance(n, FUNCTIONS) and defs[n.name] == 1}
        self.imports: dict[str, str] = {}
        conflicts = set()
        for node in walk(tree):
            if isinstance(node, ast.Import):
                found = [(a.asname or a.name.split(".")[0], a.name if a.asname else a.name.split(".")[0])
                         for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                found = [(a.asname or a.name, f"{'.' * node.level}{node.module or ''}.{a.name}") for a in node.names]
            else:
                continue
            for name, target in found:
                if self.imports.setdefault(name, target) != target:
                    conflicts.add(name)
        for name in conflicts:
            del self.imports[name]
        self._constants = self._parents = None

    def constants(self) -> dict[str, ast.expr]:
        """Module-level names that are assigned once and never changed, with their value."""
        if self._constants is None:
            self._constants = self._find_constants()
        return self._constants

    def _find_constants(self):
        inside = set()  # nodes that belong to a function or class, not to the module itself
        for node in self.tree.body:
            for n in walk(node):
                if isinstance(n, (*FUNCTIONS, ast.ClassDef, ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp,
                                  ast.GeneratorExp)):
                    inside.update(id(x) for x in walk(n) if x is not n)
        bound = Counter()
        for n in walk(self.tree):
            if isinstance(n, ast.Global):
                bound.update({name: 2 for name in n.names})
            elif id(n) not in inside:
                if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load):
                    bound[n.id] += 1
                elif isinstance(n, (*FUNCTIONS, ast.ClassDef)):
                    bound[n.name] += 1
        bound.update(self.imports.keys())
        values = {}
        for s in self.tree.body:
            target = s.targets[0] if isinstance(s, ast.Assign) and len(s.targets) == 1 else (
                s.target if isinstance(s, ast.AnnAssign) and s.value is not None else None)
            if isinstance(target, ast.Name) and bound[target.id] == 1:
                values[target.id] = s.value
        for n in walk(self.tree):
            if isinstance(n, ast.Name) and n.id in values and isinstance(n.ctx, ast.Load) \
                    and not self.only_read(n) and not _immutable(values[n.id]):
                del values[n.id]
        return values

    def only_read(self, node) -> bool:
        """This use of a set, list or dict cannot change it."""
        if self._parents is None:
            self._parents = {id(c): n for n in walk(self.tree) for c in ast.iter_child_nodes(n)}
        p = self._parents.get(id(node))
        if isinstance(p, ast.Compare):
            return True
        if isinstance(p, ast.Subscript):
            return p.value is node and isinstance(p.ctx, ast.Load)
        if isinstance(p, ast.Attribute):
            return p.attr in READS
        if isinstance(p, ast.Call):
            name = dotted(p.func) or ""
            return p.func is not node and (name in READERS or name.endswith((".join", ".issubset", ".isdisjoint",
                                                                             ".issuperset", ".startswith", ".endswith")))
        if isinstance(p, ast.comprehension) or isinstance(p, (ast.For, ast.AsyncFor)):
            return p.iter is node
        return isinstance(p, (ast.BinOp, ast.UnaryOp, ast.If, ast.BoolOp))

    def qualified(self, func, local) -> str | None:
        """`path.join` after `from os import path` -> "os.path.join". None for methods of a variable."""
        name = dotted(func)
        if not name:
            return None
        head, _, rest = name.partition(".")
        if head in local:
            return None
        if head in self.imports:
            return self.imports[head] + (f".{rest}" if rest else "")
        if head in self.functions or head in self.constants():
            return None
        return name if hasattr(builtins, head) else None


def _immutable(value) -> bool:
    if isinstance(value, (ast.Constant, ast.JoinedStr)):
        return True
    if isinstance(value, ast.Tuple):
        return all(_immutable(e) for e in value.elts)
    if isinstance(value, ast.BinOp):
        return _immutable(value.left) and _immutable(value.right)
    if isinstance(value, ast.Attribute):
        return True  # string.ascii_letters
    return isinstance(value, ast.Call) and (dotted(value.func) or "") in (
        "re.compile", "frozenset", "str", "Path", "pathlib.Path", "os.path.join", "os.path.abspath", "os.path.dirname",
        "os.path.realpath", "os.getenv", "os.environ.get")
