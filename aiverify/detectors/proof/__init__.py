"""Proofs that a finding is not exploitable.

The taint engine reports that attacker input reaches a dangerous call. Often the code has checked the
input on the way, in one of a thousand styles that no list of known-good patterns can cover:

    if set(host) - set(string.ascii_lowercase + "."):
        abort(400)
    os.system("ping -c 1 " + host)

`prove()` follows the strings along every path to the call and asks the Z3 solver whether any input
passes the checks and still leaves its place there: its shell word, its SQL quotes, its folder. If Z3
answers that none exists, the finding is ruled out. Code that is not understood only makes a proof fail.

    languages   sets of strings, and Python's `re` patterns as such sets
    values      unknown strings and what is known about them
    module      constants, imports and functions of the file
    reader      the value of an expression
    paths       statements, branches and loops
    places      shell words, SQL quotes, path components, HTML text ...
    solver      questions for Z3

Assumptions: a POSIX shell; constants of a file are not changed from another file; annotations such as
`name: str` are true. An `assert` counts for nothing, because `python -O` removes it.
"""

from __future__ import annotations

import ast
import threading
import time

from aiverify.detectors.taint.syntax import annotation_name, decorator_name, walk
from aiverify.detectors.taint.knowledge import ROUTE_DECORATORS

try:
    import z3  # noqa: F401
    AVAILABLE = True
except ImportError:  # the scanner works without it, only with more false alarms
    AVAILABLE = False

_LOCK = threading.Lock()  # Z3's default context must not be shared between threads
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


class Prover:
    """Proofs for the findings of one file."""

    def __init__(self, tree: ast.Module, seconds: float = 12):
        self.tree, self._module = tree, None
        self.seconds = seconds  # for all findings of the file together

    def prove(self, node, kind: str, sink: str = "") -> str | None:
        """Why the call at `node` cannot be exploited, or None if that could not be proven."""
        if not AVAILABLE:
            return None
        from aiverify.detectors.proof.places import PLACES, argument
        if kind not in PLACES:
            return None
        target = argument(node, kind, sink)
        if target is None:
            return None
        if self.seconds <= 0:
            return None
        start = time.monotonic()
        try:
            with _LOCK:
                return self._prove(node, target, PLACES[kind], sink)
        finally:
            self.seconds -= time.monotonic() - start

    def _prove(self, node, target, place, sink):
        from aiverify.detectors.proof.module import Module, is_checked
        from aiverify.detectors.proof.paths import Paths, names_in_functions
        from aiverify.detectors.proof.places import Unclear, not_
        from aiverify.detectors.proof.reader import GiveUp, Reader
        from aiverify.detectors.proof.solver import OutOfTime, Solver
        from aiverify.detectors.proof.values import Text
        if self._module is None:
            self._module = Module(self.tree)
        function = self._enclosing(node)
        if function is not None and any(isinstance(n, ast.Nonlocal) for n in walk(function)):
            return None
        solver = Solver()
        body = (function or self.tree).body
        if not is_checked(body, target, self._module.functions):
            return None
        shared = names_in_functions(body)
        if function is None:  # names the module never changes are safe to share
            shared -= self._module.constants().keys()
        paths = Paths(self._module, solver, node, shared=shared)
        try:
            paths.block(body, [self._entry(function)])
            if not paths.reached:
                return None
            reader, places, possible = Reader(self._module, solver), set(), False
            for state in paths.reached:
                text = reader.text(reader.value(target, state), state)
                for var, safe, where in place(text, module=self._module, sink=sink):
                    places.add(where)
                    if var in state.ours or safe is not None and safe.letters >= state.letters_of(Text((var,))) and \
                            safe.letters:
                        continue
                    facts = state.about(frozenset({var}))
                    if safe is None or not facts or not solver.impossible(facts, z3.InRe(var.z, not_(safe.language))):
                        return None
                possible = possible or solver.possible([f for f, _ in state.facts])
            # If nothing at all can reach the call, a misunderstanding is more likely than dead code.
            if not possible or not places:
                return None
            return "no input that passes the checks can leave " + " or ".join(sorted(places))
        except (GiveUp, OutOfTime, Unclear, RecursionError, z3.Z3Exception):
            return None

    def _enclosing(self, node):
        """The innermost function around the node."""
        best = None
        for n in walk(self.tree):
            if isinstance(n, FUNCTIONS) and node is not n and node in walk(n) and node not in n.decorator_list \
                    and (best is None or n in walk(best)):
                best = n
        return best

    @staticmethod
    def _entry(function):
        from aiverify.detectors.proof.values import State, Text, Var
        if function is None:
            return State()
        routed = any(decorator_name(d) in ROUTE_DECORATORS for d in function.decorator_list)
        a = function.args
        env = {}
        for p in [*a.posonlyargs, *a.args, *a.kwonlyargs, *filter(None, [a.vararg, a.kwarg])]:
            env[p.arg] = Text((Var(routed or annotation_name(p.annotation) == "str"),))
        return State(env)
