"""Every path through a function, up to the dangerous call or to the values it returns."""

from __future__ import annotations

import ast

from aiverify.detectors.proof.reader import GiveUp, Reader
from aiverify.detectors.proof.values import (
    Characters, Known, Number, State, Strings, Text, Var, fact,
)
from aiverify.detectors.proof.languages import LETTERS, either, many, one_of
from aiverify.detectors.taint.syntax import dotted, walk

import z3

MAX_PATHS = 48
NEVER_RETURNS = {"sys.exit", "os._exit", "exit", "quit", "flask.abort", "abort", "bottle.abort", "werkzeug.exceptions.abort"}
SCOPES = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.Lambda)


def follow(module, solver, body, start: State, depth: int) -> list:
    """(state, value) for every way a function can return."""
    run = Paths(module, solver, None, depth, names_in_functions(body))
    for state in run.block(body, [start]):
        run.returned.append((state, Known(None)))
    return run.returned


def names_in_functions(body) -> frozenset:
    """Names that functions defined in this body use, and could therefore change the contents of."""
    return frozenset(n.id for statement in body for f in walk(statement)
                     if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef))
                     for n in walk(f) if isinstance(n, ast.Name))


class Paths:
    def __init__(self, module, solver, target, depth: int = 0, shared=frozenset()):
        self.module, self.solver, self.target = module, solver, target
        self.reader = Reader(module, solver, depth)
        self.reached: list[State] = []    # the state of each path that arrives at the target
        self.returned: list[tuple] = []
        self.loops: list[tuple] = []      # (states at break, states at continue)
        self.shared = shared              # names that other functions can reach

    # ----------------------------------------------------------- the target --
    def _arrive(self, node, state):
        """Remember the state if the dangerous call is part of this expression."""
        if self.target is None or node is None or self.target not in walk(node):
            return
        state = state.copy()
        for scope in walk(node):  # names of a comprehension or lambda around it are not ours
            if isinstance(scope, SCOPES) and self.target in walk(scope):
                for n in walk(scope):
                    if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                        state.env[n.id] = Text((Var(),))
                    elif isinstance(n, ast.arg):
                        state.env[n.arg] = Text((Var(),))
        self.reached.append(state)

    # ----------------------------------------------------------- statements --
    def block(self, body, states) -> list[State]:
        for statement in body:
            out = []
            for state in states:
                out += self.statement(statement, state)
            states = self._limit(out)
            if not states:
                break
        return states

    def _limit(self, states):
        """Drop duplicates; merge everything when there are too many paths."""
        unique = {}
        for s in states:
            unique.setdefault((tuple(id(f) for f, _ in s.facts), s.text, s.ours,
                               tuple(sorted((k, id(v)) for k, v in s.env.items()))), s)
        states = list(unique.values())
        if len(states) <= MAX_PATHS:
            return states
        first, rest = states[0], states[1:]
        shared = [f for f in first.facts if all(any(f[0] is g for g, _ in s.facts) for s in rest)]
        env = {k: v if all(s.env.get(k) is v for s in rest) else Text((Var(),)) for k, v in first.env.items()}
        for s in rest:
            for k in s.env.keys() - env.keys():
                env[k] = Text((Var(),))
        limits = {v: frozenset().union(*(s.limits.get(v, v.letters) for s in states)) for v in first.limits}
        return [State(env, shared, frozenset.intersection(*(s.text for s in states)),
                      frozenset.intersection(*(s.ours for s in states)), limits)]

    def statement(self, s, state) -> list[State]:
        self.solver.tick()
        method = getattr(self, f"_{type(s).__name__.lower()}", None)
        if method:
            return method(s, state)
        for child in ast.iter_child_nodes(s):
            if isinstance(child, ast.expr):
                self._arrive(child, state)
                self.reader.value(child, state)
        return [state]

    def _expr(self, s, state):
        self._arrive(s.value, state)
        if isinstance(s.value, ast.Call):
            name = self.module.qualified(s.value.func, state.env) or ""
            if name in NEVER_RETURNS:
                return []
        self.reader.value(s.value, state)
        return [state]

    def _assign(self, s, state):
        self._arrive(s, state)
        value = self.reader.value(s.value, state)
        for target in s.targets:
            self._bind(target, value, s.value, state)
        return [state]

    def _annassign(self, s, state):
        if s.value is not None:
            self._arrive(s, state)
            self._bind(s.target, self.reader.value(s.value, state), s.value, state)
        return [state]

    def _augassign(self, s, state):
        self._arrive(s, state)
        value = self.reader.value(s.value, state)
        if isinstance(s.target, ast.Name):
            old = state.env.get(s.target.id)
            if isinstance(s.op, ast.Add) and isinstance(old, Text) and isinstance(value, Text):
                state.env[s.target.id] = old + value
            else:
                self.reader._forget_changed(s.target, state)
                state.env[s.target.id] = Text((Var(),))
        else:
            self._bind(s.target, value, s.value, state)
        return [state]

    def _bind(self, target, value, node, state):
        if isinstance(target, ast.Name):
            if isinstance(value, Known) and isinstance(value.value, (list, set, dict)) and target.id in self.shared:
                value = Text((Var(),))  # another function may change its contents
            state.env[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            parts = [None] * len(target.elts)
            if isinstance(node, (ast.Tuple, ast.List)) and len(node.elts) == len(parts):
                parts = [self.reader.value(e, state) for e in node.elts]
            elif isinstance(value, Strings):
                parts = [state.new(letters=value.first if i == 0 else value.letters) for i in range(len(parts))]
            for t, v in zip(target.elts, parts):
                if isinstance(t, ast.Starred):
                    t, v = t.value, None
                self._bind(t, v if v is not None else Text((Var(),)), None, state)
        elif isinstance(target, (ast.Attribute, ast.Subscript)):  # table[key] = value, self.table = table
            self.reader._forget_changed(target.value, state)
            if node is not None:
                self.reader._forget_touched(node, state)

    def _delete(self, s, state):
        for t in s.targets:
            if isinstance(t, ast.Name):
                state.env[t.id] = Text((Var(),))
            elif isinstance(t, ast.Subscript):
                self.reader._forget_changed(t.value, state)
        return [state]

    def _return(self, s, state):
        self._arrive(s, state)
        value = self.reader.value(s.value, state) if s.value is not None else Known(None)
        self.returned.append((state, value))
        return []

    def _raise(self, s, state):
        self._arrive(s, state)
        return []

    def _assert(self, s, state):
        self._arrive(s, state)
        return [state]  # `python -O` skips it, so it proves nothing

    def _pass(self, s, state):
        return [state]

    def _functiondef(self, s, state):
        if self.module.functions.get(s.name) is not s:
            state.env[s.name] = Text((Var(),))
        return [state]

    _asyncfunctiondef = _classdef = _functiondef
    _import = _importfrom = _nonlocal = _pass

    def _global(self, s, state):
        raise GiveUp("global variables")

    def _if(self, s, state):
        self._arrive(s.test, state)
        test = self.reader.condition(s.test, state)
        out = []
        for facts, body in ((test.yes, s.body), (test.no, s.orelse)):
            branch = state.knowing(facts)
            if branch is not None:
                out += self.block(body, [branch])
        return out

    # ---------------------------------------------------------------- loops --
    @staticmethod
    def _forget_assigned(nodes, state) -> State:
        """The state after any number of rounds: whatever the loop assigns is unknown."""
        state = state.copy()
        changed = {n.id for node in nodes for n in walk(node) if isinstance(n, ast.Name)
                   and not isinstance(n.ctx, ast.Load)}
        # lists, sets and dicts can also change without being assigned
        used = {n.id for node in nodes for n in walk(node) if isinstance(n, ast.Name)}
        for name in used:
            value = state.env.get(name)
            if isinstance(value, Known) and isinstance(value.value, (list, set, dict)):
                changed.add(name)
        for name in changed:
            state.env[name] = Text((Var(),))
        return state

    def _loop(self, body, states):
        self.loops.append(([], []))
        states = self.block(body, states)
        broke, continued = self.loops.pop()
        return states + continued, broke

    def _break(self, s, state):
        if self.loops:
            self.loops[-1][0].append(state)
        return []

    def _continue(self, s, state):
        if self.loops:
            self.loops[-1][1].append(state)
        return []

    def _while(self, s, state):
        self._arrive(s.test, state)
        later = self._forget_assigned([s.test, *s.body], state)
        self._arrive(s.test, later)
        after = []
        now = self.reader.condition(s.test, state)
        done = state.knowing(now.no)  # never entered
        if done is not None:
            after.append(done)
        again = self.reader.condition(s.test, later)
        inside = later.knowing(again.yes)
        broke = []
        if inside is not None and not now.yes.impossible:
            _, broke = self._loop(s.body, [inside])
            done = later.knowing(again.no)
            if done is not None:
                after.append(done)
        return self.block(s.orelse, after) + broke

    def _for(self, s, state):
        self._arrive(s.iter, state)
        source = self.reader.value(s.iter, state)
        later = self._forget_assigned([s.target, *s.body], state)
        entry = later.copy()
        self._bind(s.target, self._item(source, entry), None, entry)
        _, broke = self._loop(s.body, [entry])
        text = source if isinstance(source, Text) else source.text if isinstance(source, Characters) else None
        after = [later]
        if text is not None and text.vars and isinstance(s.target, ast.Name) and len(s.body) <= 4 \
                and self.target not in walk(s) and not any(isinstance(n, (ast.For, ast.While, ast.Try)) for b in s.body
                                                           for n in walk(b)):
            allowed = self._passing(s, later)
            if allowed != LETTERS and self.reader._only(text, allowed).yes.formulas:
                after[0].learn(self.reader._only(text, allowed).yes)
                if self.reader.sure and not self.reader._certain(text, state):
                    after = [later]  # a list instead of a str: the facts are dropped when it is printed
        else:
            after.append(state)  # not a single round
        return self.block(s.orelse, self._limit(after)) + broke

    _asyncfor = _for

    def _item(self, source, state):
        if isinstance(source, Text) and source.vars and self.reader._certain(source, state):
            letters = self.reader.letters(source, state)
            return state.new(one_of(letters), letters=letters)
        if isinstance(source, (Strings, Characters)):
            return state.new(letters=source.letters)
        if isinstance(source, Known) and isinstance(source.value, (list, tuple, set, frozenset, dict)) and source.value:
            return self.reader._choice(list(source.value), state)
        return Text((Var(),))

    def _passing(self, s, state) -> frozenset:
        """The characters with which `for c in text: ...` reaches its next round."""
        out = set()
        keep = self.reached, self.returned
        for c in LETTERS:
            entry = state.copy()
            entry.env[s.target.id] = Text((c,))
            passed, _ = self._loop(s.body, [entry])
            if passed:
                out.add(c)
        self.reached, self.returned = keep
        return frozenset(out)

    # ---------------------------------------------------------- with and try --
    def _with(self, s, state):
        for item in s.items:
            self._arrive(item.context_expr, state)
            value = self.reader.value(item.context_expr, state)
            if item.optional_vars is not None:
                self._bind(item.optional_vars, value if isinstance(value, Text) else Text((Var(),)), None, state)
        # contextlib.suppress() and its like may end the block early and go on after it
        interrupted = self._forget_assigned(s.body, state)
        return self.block(s.body, [state]) + [interrupted]

    _asyncwith = _with

    def _try(self, s, state):
        interrupted = self._forget_assigned(s.body, state)
        out = self.block(s.orelse, self.block(s.body, [state.copy()]))
        for handler in s.handlers:
            entry = interrupted.copy()
            if handler.name:
                entry.env[handler.name] = Text((Var(),))
            out += self.block(handler.body, [entry])
        if s.finalbody:
            if self.target is not None and any(self.target in walk(b) for b in s.finalbody):
                nodes = [*s.body, *(b for h in s.handlers for b in h.body), *s.orelse]
                self.block(s.finalbody, [self._forget_assigned(nodes, state)])
            out = self.block(s.finalbody, self._limit(out))
        return out

    _trystar = _try

    def _match(self, s, state):
        self._arrive(s.subject, state)
        self.reader.value(s.subject, state)
        out = [state]
        for case in s.cases:
            entry = state.copy()
            for n in walk(case.pattern):
                name = getattr(n, "name", None) or getattr(n, "rest", None)
                if isinstance(name, str):
                    entry.env[name] = Text((Var(),))
            self._arrive(case.guard, entry)
            out += self.block(case.body, [entry])
        return out


__all__ = ["MAX_PATHS", "Number", "Paths", "either", "fact", "follow", "many", "z3"]
