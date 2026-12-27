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

The engine is split by topic in `aiverify/detectors/taint/`:

    knowledge          sources, sinks, sanitisers and CWE numbers (start here to add an API)
    statements         assignments, branches, loops
    expressions        the lattice value of an expression
    calls              functions and methods we have the source of
    objects            attacker data stored in object attributes
    guards             conditions that validate a value
    sinks, sql_text    dangerous calls, and SQL built as text
    fetches            requests to an address that the caller of a function chooses
    purposes           values that are safe as an address, a path or HTML, but not for everything
    settings           unsafe options, no taint needed
    hardcoded_secrets  passwords and keys in the source
    reporting          findings, flow edges, where a value came from

What remains is handed to `aiverify/detectors/proof/`, which rules out findings that no input can exploit.

Public interface (used by analyzer/engine.py):
    det = SecurityDetector(); det.visit(tree); det.issues; det.flow_edges
"""

from __future__ import annotations

import ast
from typing import Optional

from aiverify.detectors import library_rules
from aiverify.detectors.ai_sources import TOOL_ARGUMENT, AISources
from aiverify.detectors.proof import Prover
from aiverify.detectors.taint.calls import Calls
from aiverify.detectors.taint.expressions import Expressions
from aiverify.detectors.taint.fetches import Fetches
from aiverify.detectors.taint.guards import Guards
from aiverify.detectors.taint.hardcoded_secrets import HardcodedSecrets
from aiverify.detectors.taint.knowledge import MODELLED, TAINTED
from aiverify.detectors.taint.model import ClassInfo, FunctionInfo
from aiverify.detectors.taint.objects import Objects
from aiverify.detectors.taint.purposes import Purposes
from aiverify.detectors.taint.reporting import Reporting
from aiverify.detectors.taint.settings import Settings
from aiverify.detectors.taint.sinks import Sinks
from aiverify.detectors.taint.sql_text import SqlText
from aiverify.detectors.taint.statements import Statements


class SecurityDetector(Statements, Expressions, Calls, Objects, Guards, Fetches, Purposes,
                       Sinks, SqlText, Settings, HardcodedSecrets, Reporting):
    """Analyses one file. Each base class holds one part of the engine (see the table above)."""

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
        self._seen_issues: dict = {}  # (type, line) -> the calls it was reported for
        self.ruled_out: list[dict] = []  # findings that were proven harmless
        self._seen_edges: set = set()
        self.functions: dict[str, FunctionInfo] = {}  # call targets, by name (first wins)
        self._all_functions: list[FunctionInfo] = []  # every definition, incl. same-named methods
        self._summaries: dict[tuple, int] = {}
        self._in_progress: set = set()
        self._return_stack: list[list[int]] = []
        self._safe_stack: list[set] = []       # purposes that everything returned so far is safe for
        self._summaries_safe: dict = {}
        self._last_safe: frozenset = frozenset()
        self._call_safe: dict[int, frozenset] = {}  # id(call) -> purposes that its result is safe for
        self._checked = False  # some expression was checked where it stands: is_safe_url(request.args["next"])
        # provenance: which source labels (e.g. "request.args", "input()") reach a name
        self._prov: dict[str, set] = {}
        self._derived: dict[str, set] = {}  # path/URL variable -> names it was built from
        self._slash_checked: set[str] = set()  # names of which only a leading "/" was checked
        self._knows_double_slash = False
        self._resolved: set[str] = set()  # names of paths without ".."
        self._queries: set[str] = set()  # names that hold a query object, not SQL text
        self._asking: set[str] = set()  # helpers being looked at, against endless recursion
        self._uploads: set[str] = set()  # names that hold an uploaded file, not a file name
        self._ret_prov: dict[str, set] = {}
        self._fn_stack: list[FunctionInfo] = []
        self.classes: dict[str, ClassInfo] = {}
        # variable -> the argument lists stored in it, None once it held anything else
        self._argvs: dict[str, Optional[list[ast.List]]] = {}
        self._types: dict[str, ClassInfo] = {}  # local variable -> class of the object in it
        self.new_attrs = False  # attacker data was stored in an attribute during this pass
        self._from_imports: dict[str, str] = {}  # local name -> "module.attr"
        self._module_aliases: dict[str, str] = {}  # "sp" -> "subprocess"

    def prepare(self, tree):
        """Collect functions and run flow-insensitive checks (no taint yet)."""
        if not isinstance(tree, ast.Module):
            tree = ast.Module(body=[tree], type_ignores=[])
        self._tree = tree
        self._knows_double_slash = any(
            isinstance(n, ast.Constant) and isinstance(n.value, str) and (n.value.startswith("//") or "^/" in n.value or "\\/" in n.value)
            or isinstance(n, ast.Attribute) and n.attr in ("netloc", "hostname")
            or isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Load) and ast.unparse(n.slice) in ("1", "1:2", ":2")
            for n in ast.walk(tree))
        methods = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                cls = ClassInfo(node, self)
                self.classes.setdefault(node.name, cls)
                methods.update((id(f.node), f) for f in cls.methods.values())
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn = methods.get(id(node)) or FunctionInfo(node)
                self._all_functions.append(fn)
                if fn.cls is None:
                    self.functions.setdefault(node.name, fn)
        for node in tree.body:  # imports first, so cross-file calls resolve before the walk
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                self._record_import(node)
        self.ai = AISources(tree)
        learned = library_rules.rules()
        self._learned = {i: (q, learned[q]) for i, q in library_rules.library_calls(tree).items()
                         if q in learned and q not in MODELLED} if learned else {}
        for fn in self._all_functions:
            if id(fn.node) in self.ai.tools:
                a = fn.node.args
                fn.is_tool = True
                fn.model_params = {p.arg for p in a.posonlyargs + a.args if AISources.model_chooses(p)}
        # `import app.reports`, then app.reports.execute(name): a function of that module, not a database
        self._modules = {a.asname or a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        self._prepare_fetches(tree)
        self._prepass(tree)
        self._prepared = True

    def visit(self, tree):
        if not getattr(self, "_prepared", False):
            self.prepare(tree)
        # Data stored on self in one method is read in another, in any order: repeat until
        # no new attribute receives attacker data.
        for _ in range(3):
            self.new_attrs = False
            self.run_pass()
            if not self.new_attrs:
                break
        self.finish()

    def run_pass(self):
        self._summaries.clear()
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
                    self._prov.setdefault(p, set()).add(
                        f"{TOOL_ARGUMENT} '{p}'" if fn.is_tool else f"URL parameter '{p}'")
            self._call_function(fn, taint, module_env)

    def finish(self):
        self._report_sql_builds()
        self._report_fetches()
        self._drop_shadowed_risks()
        self._prover = Prover(self._tree)
        self._rule_out()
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

    def lookup(self, qualified: str, depth: int = 0):
        mod, _, fn = qualified.rpartition(".")
        m = self._module(mod) if mod else None
        if m is None:
            return None
        det = self.detectors[m]
        f = det.functions.get(fn)
        if f is None and depth < 5:  # re-exported from the package's __init__
            again = det._from_imports.get(fn)
            return self.lookup(again, depth + 1) if again else None
        return (det, f) if f is not None else None

    def lookup_class(self, qualified: str, depth: int = 0) -> Optional[ClassInfo]:
        mod, _, name = qualified.rpartition(".")
        m = self._module(mod) if mod else None
        if m is None:
            return None
        det = self.detectors[m]
        if name in det.classes:
            return det.classes[name]
        again = det._from_imports.get(name)  # re-exported from the package's __init__
        return self.lookup_class(again, depth + 1) if again and depth < 5 else None

    def run(self) -> dict[str, SecurityDetector]:
        for m, det in self.detectors.items():
            det.prepare(self._trees[m])
        for _ in range(3):  # see SecurityDetector.visit
            for det in self.detectors.values():
                det.new_attrs = False
                det._summaries.clear()
            for det in self.detectors.values():
                det.run_pass()
            if not any(det.new_attrs for det in self.detectors.values()):
                break
        for det in self.detectors.values():
            det.finish()
        return self.detectors
