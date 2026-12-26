"""The value of an expression on one path. Whatever is not understood becomes an unknown string, so a
proof can only fail because of it, never succeed because of it."""

from __future__ import annotations

import ast
import re
import string

import z3

from aiverify.detectors.proof.languages import (
    ANYTHING, CONTROL, DIGITS, EPSILON, LETTERS, class_of, either, many, one_of, pattern, then,
)
from aiverify.detectors.proof.module import READS
from aiverify.detectors.proof.values import (
    NEVER, Characters, Condition, Facts, Known, Number, Regex, State, Strings, Text, Unknown, Var, fact,
)
from aiverify.detectors.taint.syntax import dotted, walk

SEPARATORS = frozenset("/\\")
SPACE = frozenset(c for c in LETTERS if c.isspace())
DECIMAL = frozenset(c for c in LETTERS if c.isdecimal())
ALNUM = frozenset(string.ascii_letters + string.digits)
HEX = frozenset("0123456789abcdef")
WORD = frozenset(c for c in LETTERS if not c.isascii() or re.fullmatch(r"[\w@%+=:,./-]", c)
                 or c in CONTROL - set("\t\n\r\v\f"))  # no meaning in a POSIX shell; NUL is refused by the OS
INTEGER = then(z3.Option(z3.Re("-")), z3.Plus(one_of(DIGITS)))
INTEGER_LITERAL = then(many(SPACE), z3.Option(one_of("+-")), z3.Plus(one_of(DECIMAL)),
                       z3.Star(then(z3.Re("_"), z3.Plus(one_of(DECIMAL)))), many(SPACE))
QUOTED = either(z3.Plus(one_of(WORD)), then(z3.Re("'"), z3.Star(either(one_of(LETTERS - {"'"}), z3.Re("'\"'\"'"))),
                                            z3.Re("'")))
FILE_NAME = z3.Option(then(one_of(ALNUM | {"-"}), many(ALNUM | set("_.-"))))

CHAR_TESTS = {"isalnum", "isalpha", "isdigit", "isdecimal", "isnumeric", "isspace"}
CASE = {"lower", "upper", "casefold", "title", "capitalize", "swapcase"}
STR_ONLY = CHAR_TESTS | CASE | {
    "strip", "lstrip", "rstrip", "replace", "translate", "split", "rsplit", "splitlines", "partition", "rpartition",
    "startswith", "endswith", "isprintable", "isascii", "isidentifier", "islower", "isupper", "istitle", "zfill",
    "ljust", "rjust", "center", "expandtabs", "removeprefix", "removesuffix", "encode", "format", "join"}
STRING_CONSTANTS = {f"string.{n}": getattr(string, n) for n in (
    "ascii_letters", "ascii_lowercase", "ascii_uppercase", "digits", "hexdigits", "octdigits", "punctuation",
    "printable", "whitespace")}
HTML = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#x27;"}
ESCAPES_HTML = {"html.escape", "markupsafe.escape", "flask.escape", "django.utils.html.escape", "cgi.escape"}
REQUEST_TEXT = re.compile(r"(?:^|\.)(?:request|req)\.(?:args|form|values|GET|POST|cookies|headers|query_params|"
                          r"path_params|match_info|COOKIES|META)$")
TEXT_CALLS = {"input", "os.getenv", "os.environ.get"}
CONTAINERS = (list, tuple, set, frozenset, dict)
MAX_ITEMS = 256


class Odd(str):
    """A literal with non-ASCII characters: LETTERS cannot speak about it."""


class GiveUp(Exception):
    pass


class Reader:
    def __init__(self, module, solver, depth: int = 0):
        self.module, self.solver, self.depth = module, solver, depth
        self.sure = True  # False inside `a and b`, `x if c else y`: that part may not have been evaluated

    # ------------------------------------------------------------- values --
    def value(self, node, state: State):
        method = getattr(self, f"_{type(node).__name__.lower()}", None)
        if method is None:
            self._forget_touched(node, state)
            return self._unknown()
        return method(node, state)

    @staticmethod
    def _unknown(is_text=False):
        return Text((Var(is_text),))

    def text(self, value, state: State, formatting: bool = True) -> Text:
        """The value as a string: what f"{value}" or str(value) gives."""
        if isinstance(value, Text):
            if formatting and any(not v.is_text and v not in state.text for v in value.vars):
                # Perhaps not a str: `";" in ["a;b"]` is False, and yet str() of that list has a ";".
                return Text(tuple(p if isinstance(p, str) or p.is_text or p in state.text else Var(True)
                                  for p in value.pieces), value.joined)
            return value
        if isinstance(value, Known) and not isinstance(value.value, CONTAINERS):
            return Text((str(value.value),))
        if isinstance(value, Number):
            return state.new(INTEGER, letters=DIGITS | {"-"})
        return self._unknown(True)

    def letters(self, text: Text, state: State) -> frozenset:
        if any(isinstance(p, Odd) for p in text.pieces):
            return LETTERS
        return state.letters_of(text)

    @staticmethod
    def plain(value) -> str | None:
        """The constant string behind a value, if its characters are all in LETTERS' ASCII part."""
        if isinstance(value, Text) and value.constant is not None and not any(isinstance(p, Odd) for p in value.pieces):
            return value.constant
        return None

    @staticmethod
    def python(value):
        """The Python object behind a constant value; raises LookupError for anything else."""
        if isinstance(value, Known):
            return value.value
        if isinstance(value, Text) and value.constant is not None:
            return Odd(value.constant) if any(isinstance(p, Odd) for p in value.pieces) else value.constant
        raise LookupError

    @staticmethod
    def wrap(obj):
        return Text((obj,)) if isinstance(obj, str) else Known(obj)

    def _constant(self, node, state):
        if isinstance(node.value, str):
            return Text((node.value if node.value.isascii() else Odd(node.value),))
        return self._unknown() if isinstance(node.value, bytes) else Known(node.value)

    def _name(self, node, state):
        if node.id in state.env:
            return state.env[node.id]
        constant = self.module.constants().get(node.id)
        value = Reader(self.module, self.solver, self.depth).constant_value(constant) if constant is not None else None
        if value is None:
            value = self._unknown()
        state.env[node.id] = value  # the same unknown value each time the name is read
        return value

    def constant_value(self, node):
        """A module-level value, if it is made of constants only."""
        try:
            value = self.value(node, State())
            if isinstance(value, Regex):
                return value
            self.python(value)
            return value
        except (LookupError, GiveUp):
            return None

    def _joinedstr(self, node, state):
        out = Text()
        for part in node.values:
            if isinstance(part, ast.Constant):
                out += self._constant(part, state)
                continue
            value = self.value(part.value, state)
            if part.format_spec is not None or part.conversion not in (-1, 115):
                out += self._unknown(True)
            else:
                out += self.text(value, state)
        return out

    def _binop(self, node, state):
        left, right = self.value(node.left, state), self.value(node.right, state)
        try:
            a, b = self.python(left), self.python(right)
            if not isinstance(a, Odd) and not isinstance(b, Odd):
                return self._fold(node.op, a, b)
        except LookupError:
            pass
        if isinstance(node.op, ast.Add) and (isinstance(left, Text) or isinstance(right, Text)):
            if not isinstance(left, Text) or not isinstance(right, Text):
                return self._unknown()
            if self.sure:  # str + x raises an error unless x is a str
                known = left.vars | right.vars
                if any(isinstance(p, str) or p.is_text or p in state.text for p in left.pieces + right.pieces):
                    state.text |= known
            return left + right
        if isinstance(node.op, ast.Mod) and self.plain(left) is not None:
            return self._percent(self.plain(left), node.right, right, state)
        if isinstance(node.op, ast.Div) and isinstance(left, Text) and isinstance(right, Text):  # BASE / name
            return self._join([left, right], state)
        if isinstance(node.op, (ast.Sub, ast.BitAnd)):
            test = self._set_test(node.op, left, right, state)
            if test is not None:
                return test
        return self._unknown()

    def _fold(self, op, a, b):
        try:
            if isinstance(op, ast.Div) and isinstance(a, str) and isinstance(b, str):
                return Text((a.rstrip("/") + "/" + b,), True)
            result = {ast.Add: lambda: a + b, ast.Sub: lambda: a - b, ast.BitOr: lambda: a | b, ast.BitAnd: lambda: a & b,
                      ast.Mod: lambda: a % b if isinstance(b, (str, int, tuple)) else None,
                      ast.Mult: lambda: a * b if isinstance(a, int) and isinstance(b, int) and abs(a * b) < 1 << 64 else None,
                      }.get(type(op), lambda: None)()
        except Exception:  # noqa: BLE001 - whatever Python raises, the value is not known
            result = None
        return self._unknown() if result is None else self.wrap(result)

    def _percent(self, template, node, right, state):
        """"... %s ..." % value"""
        pieces = re.split(r"(%%|%[sd]|%\(\w+\)[sd]|%)", template)
        values = [self.value(e, state) for e in node.elts] if isinstance(node, ast.Tuple) else [right]
        out = Text()
        for piece in pieces:
            if piece in ("%s", "%d"):
                if not values:
                    return self._unknown(True)
                value = values.pop(0)
                out += self.text(Number() if piece == "%d" else value, state)
            elif piece == "%%":
                out += Text(("%",))
            elif piece.startswith("%"):
                out += self._unknown(True)
                if len(piece) == 1:  # a format this does not read, e.g. %05d or %r
                    return self._unknown(True)
            else:
                out += Text((piece,))
        return out

    def _set_test(self, op, left, right, state):
        """set(text) - ALLOWED is empty when every character is allowed."""
        if not isinstance(left, Characters) or left.text is None:
            return None
        try:
            chars = self.python(right)
        except LookupError:
            return None
        chars = self._char_set(chars)
        if chars is None:
            return None
        return self._only(left.text, chars if isinstance(op, ast.Sub) else LETTERS - chars).negated()

    @staticmethod
    def _char_set(obj) -> frozenset | None:
        if isinstance(obj, (*CONTAINERS, str)) and all(isinstance(c, str) and not isinstance(c, Odd) for c in obj) \
                and not isinstance(obj, Odd):
            return frozenset(c for c in obj if len(c) == 1)
        return None

    def _only(self, text: Text, letters) -> Condition:
        """Condition: the text is made of these characters only."""
        if any(isinstance(p, Odd) for p in text.pieces):
            return Condition()
        formula = z3.InRe(text.z(), many(letters))
        return Condition(fact(formula, text, letters), fact(z3.Not(formula), text))

    def _ifexp(self, node, state):
        test = self.condition(node.test, state)
        with self._maybe():
            a, b = self.value(node.body, state), self.value(node.orelse, state)
        if test.yes.impossible:
            return b
        if test.no.impossible:
            return a
        return self._merge([(test.yes, a), (test.no, b)], state)

    def _merge(self, cases, state):
        """One value that stands for several: cases = [(facts under which it is chosen, value)]."""
        none = [f for f, v in cases if v == Known(None)]
        rest = [(f, v) for f, v in cases if v != Known(None)]
        if not rest or not all(isinstance(v, Text) for _, v in rest):
            return self._unknown()
        if none:
            return self._or_none(none, rest, state)
        if any(isinstance(p, Odd) for _, v in cases for p in v.pieces):
            return self._unknown()
        letters = frozenset().union(*(state.copy().learn(f).letters_of(v) for f, v in cases))
        var = Var(all(p.is_text or p in state.text or p in f.text for f, v in cases for p in v.vars), letters)
        about = frozenset({var}).union(*(v.vars for _, v in cases), *(vs for f, _ in cases for _, vs in f.formulas))
        state.facts += ((z3.Or(*(z3.And(var.z == v.z(), *(x for x, _ in f.formulas)) for f, v in cases)), about),)
        if all(v.constant is not None or v.var is not None and (v.var in f.ours or v.var in state.ours)
               for f, v in cases):
            state.ours |= {var}
        return Text((var,), any(v.joined for _, v in cases))

    def _or_none(self, none, rest, state):
        """A string or None, with what follows from `value is None`."""
        result = self._merge([*rest, *((f, Text(("None",))) for f in none)], state)
        missing = present = NEVER
        for f in none:
            missing = missing | f
        for f, v in rest:
            ours = v.constant is not None or v.var is not None and (v.var in f.ours or v.var in state.ours)
            present = present | (f & fact(result.z() == v.z(), result + v, ours=result.vars if ours else frozenset()))
        self.none_of[result.var] = Condition(missing, present)
        return result

    def _maybe(self):
        reader = self

        class Unsure:
            def __enter__(self):
                self.before, reader.sure = reader.sure, False

            def __exit__(self, *_):
                reader.sure = self.before
        return Unsure()

    def _namedexpr(self, node, state):
        value = self.value(node.value, state)
        state.env[node.target.id] = value if self.sure else self._unknown()
        return value

    def _await(self, node, state):
        return self.value(node.value, state)

    def _container(self, node, state, kind):
        if len(node.elts) > MAX_ITEMS or any(isinstance(e, ast.Starred) for e in node.elts):
            return self._unknown()
        try:
            return Known(kind(self.python(self.value(e, state)) for e in node.elts))
        except (LookupError, TypeError):
            return self._unknown()

    def _list(self, node, state):
        return self._container(node, state, list)

    def _tuple(self, node, state):
        return self._container(node, state, tuple)

    def _set(self, node, state):
        return self._container(node, state, set)

    def _dict(self, node, state):
        if len(node.keys) > MAX_ITEMS or None in node.keys:
            return self._unknown()
        try:
            return Known({self.python(self.value(k, state)): self.python(self.value(v, state))
                          for k, v in zip(node.keys, node.values)})
        except (LookupError, TypeError):
            return self._unknown()

    def _attribute(self, node, state):
        name = self.module.qualified(node, state.env) or dotted(node) or ""
        if name in STRING_CONSTANTS:
            return Text((STRING_CONSTANTS[name],))
        if name in ("os.sep", "os.path.sep"):
            return Text(("/",))
        if (dotted(node) or "").split(".")[0] in ("request", "req") and node.attr in ("path", "full_path", "method", "host", "url",
                                                                      "remote_addr", "query_string"):
            return self._unknown(True)
        owner = self.value(node.value, state)
        if isinstance(owner, Known) and node.attr not in READS:  # add = ALLOWED.add
            self._forget_changed(node.value, state)
        if isinstance(owner, Text) and node.attr in ("name", "stem", "suffix"):  # Path(x).name
            return state.new(letters=self.letters(owner, state) - SEPARATORS)
        return self._unknown()

    def _subscript(self, node, state):
        owner = self.value(node.value, state)
        if isinstance(node.slice, ast.Slice):
            key = None
        else:
            key = self.value(node.slice, state)
        if isinstance(owner, Known) and isinstance(owner.value, (dict, list, tuple)) and owner.value:
            return self._pick(owner.value, key, state)
        if isinstance(owner, Condition) and owner.match_of is not None:
            return owner.match_of if owner.whole and key == Known(0) else \
                state.new(letters=self.letters(owner.match_of, state))
        if isinstance(owner, Strings):
            first = isinstance(key, Known) and key.value == 0
            return state.new(letters=owner.first if first else owner.letters)
        if isinstance(owner, Text) and (owner.vars == frozenset() or self._certain(owner, state)):
            return state.new(letters=self.letters(owner, state))
        name = dotted(node.value) or ""
        return self._unknown(bool(REQUEST_TEXT.search(name)) or name in ("sys.argv", "os.environ"))

    def _certain(self, text, state) -> bool:
        return all(v.is_text or v in state.text for v in text.vars)

    def _pick(self, container, key, state):
        """TABLE[x]: one of the program's own constants."""
        try:
            return self.wrap(container[self.python(key)] if key is not None else None)
        except (LookupError, TypeError):
            pass
        options = list(container.values()) if isinstance(container, dict) else list(container)
        return self._choice(options, state)

    def _choice(self, options, state):
        if not options or len(options) > MAX_ITEMS or not all(isinstance(o, str) and not isinstance(o, Odd)
                                                             and o.isascii() for o in options):
            return self._unknown()
        return state.new(either(*(z3.Re(z3.StringVal(o)) for o in dict.fromkeys(options))), ours=True,
                         letters=frozenset("".join(options)))

    # -------------------------------------------------------- comprehensions --
    def _listcomp(self, node, state):
        return self._comprehension(node, state)

    _setcomp = _generatorexp = _listcomp

    def _comprehension(self, node, state):
        """`c for c in text if c.isalnum()`: evaluated for every character there is."""
        self._forget_touched(node, state)
        gen = node.generators[0]
        if len(node.generators) != 1 or gen.is_async or not isinstance(gen.target, ast.Name):
            return self._unknown()
        source = self.value(gen.iter, state)
        text = source if isinstance(source, Text) else source.text if isinstance(source, Characters) else None
        if text is None or not self._certain(text, state) and not isinstance(source, Characters):
            return self._unknown()
        out = set()
        for c in self.letters(text, state):
            kept = self._per_letter(gen.ifs, gen.target.id, c, state)
            if kept is None:
                return self._unknown()
            if kept:
                piece = self.plain(self._with(gen.target.id, c, state, node.elt))
                if piece is None:
                    return self._unknown()
                out |= set(piece)
        return Characters(None, frozenset(out))

    def _with(self, name, letter, state, node):
        inner = state.copy()
        inner.env[name] = Text((letter,))
        with self._maybe():
            return self.value(node, inner)

    def _per_letter(self, tests, name, letter, state) -> bool | None:
        """Do all the tests hold for this character? None when that is not clear."""
        inner = state.copy()
        inner.env[name] = Text((letter,))
        for test in tests:
            with self._maybe():
                c = self.condition(test, inner)
            if c.yes.impossible:
                return False
            if not c.no.impossible:
                return None
        return True

    def _quantified(self, kind, gen_node, state) -> Condition:
        """all(... for x in y) and any(... for x in y)"""
        self._forget_touched(gen_node, state)
        gen = gen_node.generators[0]
        if len(gen_node.generators) != 1 or gen.is_async or not isinstance(gen.target, ast.Name):
            return Condition()
        source = self.value(gen.iter, state)
        text = source if isinstance(source, Text) and source.constant is None else \
            source.text if isinstance(source, Characters) else None
        if text is not None:
            wanted = set()
            for c in LETTERS:
                kept = self._per_letter(gen.ifs, gen.target.id, c, state)
                holds = self._per_letter([gen_node.elt], gen.target.id, c, state)
                if kept is None or holds is None:
                    return Condition()
                if not kept or holds == (kind == "all"):
                    wanted.add(c)
            only = self._only(text, frozenset(wanted))
            return only if kind == "all" else only.negated()
        if isinstance(source, Strings) and source.source is not None and kind == "all" and not gen.ifs:
            inner = state.copy()
            part = inner.new()
            inner.env[gen.target.id] = part
            with self._maybe():
                inner.learn(self.condition(gen_node.elt, inner).yes)
            return Condition(self._only(source.source, self.letters(part, inner) | source.separator).yes)
        try:
            items = list(self.python(source))
        except (LookupError, TypeError):
            return Condition()
        if gen.ifs or len(items) > 64:
            return Condition()
        out = Condition.of(kind == "all")
        for item in items:
            inner = state.copy()
            inner.env[gen.target.id] = self.wrap(item)
            with self._maybe():
                c = self.condition(gen_node.elt, inner)
            out = Condition(out.yes & c.yes, out.no | c.no) if kind == "all" else Condition(out.yes | c.yes, out.no & c.no)
        return out

    # ---------------------------------------------------------- conditions --
    def condition(self, node, state: State) -> Condition:
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return self.condition(node.operand, state).negated()
        if isinstance(node, ast.BoolOp):
            out = self.condition(node.values[0], state)
            for v in node.values[1:]:
                with self._maybe():
                    c = self.condition(v, state)
                out = Condition(out.yes & c.yes, out.no | c.no) if isinstance(node.op, ast.And) else \
                    Condition(out.yes | c.yes, out.no & c.no)
            return out
        value = self.value(node, state)
        if isinstance(value, Text) and value.vars and self._certain(value, state):  # `if name:` for a str
            something = z3.InRe(value.z(), z3.Plus(one_of(LETTERS)))
            return Condition(fact(something, value), fact(z3.Not(something), value, ()))
        return self.truth(value)

    def truth(self, value) -> Condition:
        if isinstance(value, Condition):
            return value
        if isinstance(value, Strings) and value.found is not None:
            return value.found
        try:
            return Condition.of(bool(self.python(value)))
        except LookupError:
            return Condition()

    def _unaryop(self, node, state):
        if isinstance(node.op, ast.Not):
            return self.condition(node, state)
        value = self.value(node.operand, state)
        if isinstance(node.op, ast.USub) and isinstance(value, Known) and isinstance(value.value, (int, float)):
            return Known(-value.value)
        return Number() if isinstance(value, Number) else self._unknown()

    def _boolop(self, node, state):
        values = []
        for i, v in enumerate(node.values):
            if i:
                with self._maybe():
                    values.append(self.value(v, state))
            else:
                values.append(self.value(v, state))
        if all(isinstance(v, Text) for v in values):  # name or "default"
            return self._merge([(Facts(), v) for v in values], state)
        return self.condition(node, state)

    def _compare(self, node, state):
        if len(node.ops) != 1:
            for n in (node.left, *node.comparators):
                self.value(n, state)
            return Condition()
        op, left, right = node.ops[0], self.value(node.left, state), self.value(node.comparators[0], state)
        if isinstance(op, (ast.NotIn, ast.NotEq, ast.IsNot)):
            return self._equal_or_in({ast.NotIn: ast.In, ast.NotEq: ast.Eq, ast.IsNot: ast.Is}[type(op)], left, right,
                                     state).negated()
        if isinstance(op, (ast.In, ast.Eq, ast.Is)):
            return self._equal_or_in(type(op), left, right, state)
        if isinstance(left, Characters) and isinstance(op, (ast.LtE, ast.Lt)):  # set(name) <= ALLOWED
            test = self._set_test(ast.Sub(), left, right, state)
            return Condition(test.no, test.yes if isinstance(op, ast.LtE) else Facts()) if test else Condition()
        if isinstance(right, Characters) and isinstance(op, ast.GtE):
            test = self._set_test(ast.Sub(), right, left, state)
            return test.negated() if test else Condition()
        try:
            a, b = self.python(left), self.python(right)
            return Condition.of({ast.Lt: a < b, ast.LtE: a <= b, ast.Gt: a > b, ast.GtE: a >= b}[type(op)])
        except (LookupError, TypeError, KeyError):
            return Condition()

    def _equal_or_in(self, op, left, right, state) -> Condition:
        if op is ast.Is or op is ast.Eq and isinstance(right, Known):
            if isinstance(left, Condition) and isinstance(right, Known):  # re.fullmatch(...) is None, ... == False
                if right.value is None and left.match_of is not None or right.value is False and left.match_of is None:
                    return left.negated()
                return left if right.value is True and left.match_of is None else Condition()
            if isinstance(left, Text) and left.var is not None and left.var in self.none_of and right == Known(None):
                return self.none_of[left.var]
        try:
            a, b = self.python(left), self.python(right)
            if not self._has_odd(a) and not self._has_odd(b):
                return Condition.of(a in b if op is ast.In else a == b if op is ast.Eq else a is b)
            return Condition()
        except (LookupError, TypeError):
            pass
        if not isinstance(left, Text) or any(isinstance(p, Odd) for p in left.pieces):
            return Condition()
        if op is ast.In and not isinstance(right, Text):
            try:
                options = list(self.python(right))
            except (LookupError, TypeError):
                return Condition()
            if self._has_odd(options) or len(options) > MAX_ITEMS:
                return Condition()
            formula = z3.InRe(left.z(), either(*(z3.Re(z3.StringVal(o)) for o in options if isinstance(o, str))))
            # Equal to a str, so it is one, and it is one of the program's own values.
            letters = "".join(o for o in options if isinstance(o, str))
            return Condition(fact(formula, left, letters, text=left.vars, ours=frozenset(filter(None, [left.var]))),
                             fact(z3.Not(formula), left))
        if not isinstance(right, Text) or any(isinstance(p, Odd) for p in right.pieces):
            return Condition()
        both = left + right
        if op is ast.In:
            part = self.plain(left)
            formula = z3.Contains(right.z(), left.z()) if part is None else \
                z3.InRe(right.z(), then(ANYTHING, z3.Re(z3.StringVal(part)), ANYTHING))
            without = LETTERS - {part} if part is not None and len(part) == 1 else None
            return Condition(fact(formula, both), fact(z3.Not(formula), both, without))
        formula = left.z() == right.z()
        ours = frozenset()
        for x, y in ((left, right), (right, left)):
            if x.var is not None and (y.constant is not None or y.var in state.ours):
                ours |= {x.var}
        known = left.vars | right.vars if any(isinstance(p, str) or p.is_text or p in state.text
                                              for p in both.pieces) else frozenset()
        letters = state.letters_of(left) & state.letters_of(right)
        return Condition(fact(formula, both, letters, text=known, ours=ours), fact(z3.Not(formula), both))

    @staticmethod
    def _has_odd(obj) -> bool:
        return isinstance(obj, Odd) or isinstance(obj, CONTAINERS) and any(isinstance(x, Odd) for x in obj)

    @property
    def none_of(self) -> dict:
        """Var -> Condition "it is None", for the results of helper functions that may return None."""
        return self.solver.__dict__.setdefault("none_of", {})

    # -------------------------------------------------------------- calls --
    def _call(self, node, state):
        name = self.module.qualified(node.func, state.env)
        if isinstance(node.func, ast.Name) and name in ("any", "all") and len(node.args) == 1:
            if isinstance(node.args[0], (ast.GeneratorExp, ast.ListComp, ast.SetComp)):
                return self._quantified(name, node.args[0], state)
            return Condition()
        args = [self.value(a, state) for a in node.args]
        kwargs = {k.arg: self.value(k.value, state) for k in node.keywords}
        starred = any(isinstance(a, ast.Starred) for a in node.args) or None in kwargs
        if name and not starred:
            result = self._library(name, node, args, kwargs, state)
            if result is not None:
                return result
        if isinstance(node.func, ast.Attribute) and node.func.attr == "hexdigest":  # hashlib.sha256(data).hexdigest()
            return state.new(letters=HEX)
        if isinstance(node.func, ast.Attribute) and not name:
            owner = self.value(node.func.value, state)
            result = self._method(owner, node, args, kwargs, state) if not starred else None
            if result is not None:
                return result
            self._forget_changed(node.func.value, state)
        if isinstance(node.func, ast.Name) and node.func.id in self.module.functions \
                and node.func.id not in state.env and not starred:
            result = self._helper(self.module.functions[node.func.id], args, kwargs, state)
            if result is not None:
                return result
        self._forget_touched(node, state)
        dotted_name = dotted(node.func) or ""
        if dotted_name.endswith(".get") and REQUEST_TEXT.search(dotted_name[:-4]):
            if (dotted(next((k.value for k in node.keywords if k.arg == "type"), None)) or "") == "int":
                return self._int_or_default(args[1] if len(args) > 1 else kwargs.get("default"), state)
            return self._unknown(True)
        return self._unknown(name in TEXT_CALLS)

    def _int_or_default(self, default, state):
        options = [INTEGER, z3.Re("None")]
        if default is not None:
            text = self.plain(self.text(default, state))
            if text is None:
                return self._unknown()
            options.append(z3.Re(z3.StringVal(text)))
        out = state.new(either(*options))
        return out

    def _forget_changed(self, node, state):
        """A list, set or dict that another function gets hold of may be changed by it."""
        if isinstance(node, ast.Name):
            value = state.env.get(node.id)
            if isinstance(value, Known) and isinstance(value.value, (list, set, dict)):
                for k in [k for k, v in state.env.items() if v is value]:
                    state.env[k] = self._unknown()

    def _forget_touched(self, node, state):
        """The same for every use inside `node` that may change a container or hand it to somebody."""
        for n in walk(node):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and not self.module.only_read(n):
                self._forget_changed(n, state)

    def _library(self, name, node, args, kwargs, state):
        first = args[0] if args else None
        text = first if isinstance(first, Text) else None
        if name.startswith("re."):
            return self._regex(name[3:], first, args[1:], node.args[1:], kwargs, state)
        if name in ("str", "builtins.str") and len(args) == 1:
            return self.text(first, state)
        if name == "int" and args:
            if isinstance(first, Known):
                return Number()
            if text is not None and self.sure and len(args) == 1 and not kwargs and text.vars \
                    and all(v.is_text or v in state.text for v in text.vars):
                state.learn(fact(z3.InRe(text.z(), INTEGER_LITERAL), text, SPACE | DECIMAL | set("+-_")))
            return Number()
        if name == "float":
            return state.new(letters=DIGITS | set("+-.einfa"))
        if name in ("uuid.uuid4", "uuid.uuid1", "secrets.token_hex"):
            return state.new(letters=HEX | {"-"})
        if name in ("os.getpid", "os.getuid", "os.getgid", "random.randint", "random.randrange", "threading.get_ident",
                    "time.time_ns"):
            return Number()
        if name in ("len", "ord", "abs", "hash", "id"):
            constant = self.plain(first) if first is not None else None
            if constant is not None and name in ("len", "ord") and (name == "len" or len(constant) == 1):
                return Known(len(constant) if name == "len" else ord(constant))
            return Number()
        if name == "bool":
            return self.truth(first) if first is not None else Known(False)
        if name == "isinstance" and len(args) == 2 and text is not None and text.var is not None:
            kind = dotted(node.args[1])
            if kind == "str":
                return Condition(Facts(text=text.vars))
            if kind == "int":
                shown = either(INTEGER, z3.Re("True"), z3.Re("False"))
                return Condition(fact(z3.InRe(text.z(), shown), text, text=text.vars))
            return Condition()
        if name in ("set", "frozenset", "list", "tuple", "sorted"):
            kind = {"set": set, "frozenset": frozenset, "tuple": tuple}.get(name, list)
            if first is None:
                return self._unknown()
            if self.plain(first) is not None:
                return Known(kind(self.plain(first)))
            if isinstance(first, Known) and isinstance(first.value, CONTAINERS):
                try:
                    return Known(kind(first.value))
                except TypeError:
                    return self._unknown()
            if text is not None and self._certain(text, state):
                return Characters(text, LETTERS)
            return self._unknown()
        if name in ("os.path.join", "posixpath.join") and args and all(isinstance(a, Text) for a in args):
            return self._join(args, state)
        if name in ("pathlib.Path", "pathlib.PurePath", "pathlib.PurePosixPath") and args \
                and all(isinstance(a, Text) for a in args):
            return self._join(args, state)
        if name in ("os.path.abspath", "os.path.realpath", "os.path.normpath", "os.fspath", "os.path.expanduser") \
                and text is not None and name != "os.path.expanduser":
            return Text(text.pieces, True)
        if name == "str.maketrans":
            try:
                return Known(str.maketrans(*(self.python(a) for a in args)))
            except (LookupError, TypeError, ValueError):
                return self._unknown()
        if text is None:
            return None
        if name in ("os.path.basename", "posixpath.basename"):
            return state.new(letters=self.letters(text, state) - SEPARATORS)
        if name == "os.path.splitext":
            letters = self.letters(text, state)
            return Strings(letters, letters)
        if name in ("shlex.quote", "pipes.quote"):
            return state.new(QUOTED)
        if name in ESCAPES_HTML:
            quotes = kwargs.get("quote", args[1] if len(args) > 1 and name in ("html.escape", "cgi.escape") else None)
            if quotes is not None and quotes != Known(True):
                kept = {"'", '"'}
            else:
                kept = set() if name != "cgi.escape" else {"'", '"'}
            special = {k: v for k, v in HTML.items() if k not in kept}
            letters = self.letters(text, state)
            entities = [*(v for k, v in special.items() if k in letters), "&#39;", "&#34;"]
            rest = letters - special.keys()
            return state.new(z3.Star(either(one_of(rest) if rest else EPSILON, *map(z3.Re, entities))),
                             letters=rest | set("".join(entities)))
        if name in ("urllib.parse.quote", "urllib.parse.quote_plus", "urllib.quote"):
            safe = kwargs.get("safe", args[1] if len(args) > 1 else Text(("" if name.endswith("plus") else "/",)))
            if self.plain(safe) is None:
                return self._unknown(True)
            return state.new(letters=ALNUM | set("_.-~%") | set(self.plain(safe)) | ({"+"} if name.endswith("plus") else set()))
        if name in ("urllib.parse.unquote", "urllib.parse.unquote_plus"):
            letters = self.letters(text, state)
            return text if "%" not in letters and ("+" not in letters or name.endswith("unquote")) else self._unknown(True)
        if name in ("werkzeug.utils.secure_filename", "werkzeug.secure_filename"):
            return state.new(FILE_NAME, letters=ALNUM | set("_.-"))
        if name == "uuid.UUID":
            return state.new(letters=HEX | {"-"})
        if name == "ipaddress.IPv4Address":
            return state.new(letters=DIGITS | {"."})
        return None

    def _join(self, parts, state) -> Text:
        """os.path.join: a part that starts with "/" replaces everything before it."""
        out = parts[0]
        for part in parts[1:]:
            if part.pieces and isinstance(part.pieces[0], str) and part.pieces[0].startswith("/"):
                out = part
            else:
                before = out.pieces[-1] if out.pieces else ""
                glue = () if isinstance(before, str) and (not before or before.endswith("/")) else ("/",)
                out = Text(out.pieces + glue + part.pieces, True)
        return Text(out.pieces, True)

    # ---------------------------------------------------- regular expressions --
    def _regex(self, how, first, rest, rest_nodes, kwargs, state):
        if how == "compile":
            source = self.plain(first) if first is not None else None
            flags = self._flags(rest_nodes[0] if rest_nodes else None, kwargs)
            return Regex(source, flags) if source is not None and flags is not None else self._unknown()
        if how == "escape":
            return self._unknown(True)
        if isinstance(first, Regex):
            regex = first
        else:
            source = self.plain(first) if first is not None else None
            at = {"sub": 3, "split": 2}.get(how, 1)
            flags = self._flags(rest_nodes[at] if len(rest_nodes) > at else None, kwargs)
            if source is None or flags is None:
                return self._unknown() if how in ("sub", "split", "findall") else Condition()
            regex = Regex(source, flags)
        return self._match(how, regex, rest, state)

    @staticmethod
    def _flags(node, kwargs) -> int | None:
        """re.I | re.M as a number; 0 when absent, None when it cannot be read."""
        if "flags" in kwargs:
            return None
        if node is None:
            return 0
        total = 0
        for part in walk(node):
            if isinstance(part, ast.Attribute):
                value = getattr(re, part.attr, None)
                if not isinstance(value, re.RegexFlag):
                    return None
                total |= int(value)
            elif isinstance(part, ast.Constant):
                if not isinstance(part.value, int):
                    return None
                total |= part.value
            elif not isinstance(part, (ast.BinOp, ast.BitOr, ast.Name, ast.Load)):
                return None
        return total

    def _match(self, how, regex, args, state):
        if how in ("fullmatch", "match", "search"):
            if len(args) != 1 or not isinstance(args[0], Text) or any(isinstance(p, Odd) for p in args[0].pieces):
                return Condition()
            text = args[0]
            more, fewer, letters = pattern(regex.source, regex.flags, how)
            forbidden = class_of(regex.source, regex.flags) if how == "search" else None
            if self.sure:
                state.text |= text.vars  # anything but a str would have raised a TypeError
            known = {"text": text.vars}
            without = LETTERS - forbidden if forbidden and not regex.source.endswith("*") else None
            return Condition(fact(z3.InRe(text.z(), more), text, letters, **known),
                             fact(z3.Not(z3.InRe(text.z(), fewer)), text, without, **known), text, how == "fullmatch")
        if how == "sub" and len(args) >= 2 and isinstance(args[1], Text):
            repl, text = self.plain(args[0]), args[1]
            if repl is None:
                return self._unknown(True)
            letters = self.letters(text, state)
            removed = class_of(regex.source, regex.flags) if len(args) == 2 else None
            added = frozenset(re.sub(r"\\(?:\d+|g<\w+>)", "", repl))
            return state.new(letters=letters - (removed or frozenset()) | added)
        if how in ("findall", "split") and args and isinstance(args[0], Text):
            letters = self.letters(args[0], state)
            found = self._match("search", regex, args[:1], state) if how == "findall" else None
            kept = class_of(regex.source, regex.flags)
            if how == "findall" and kept is not None:
                letters &= kept
            return Strings(letters, letters, found=Condition(found.yes, found.no) if found else None)
        return self._unknown() if how in ("sub", "split", "findall") else None

    # ------------------------------------------------------------- methods --
    def _method(self, owner, node, args, kwargs, state):
        name = node.func.attr
        if isinstance(owner, Regex):
            return self._match(name, owner, args, state)
        if isinstance(owner, Condition) and owner.match_of is not None and name in ("group", "groups"):
            if name == "group" and owner.whole and (not args or args == [Known(0)]):
                return owner.match_of
            return state.new(letters=self.letters(owner.match_of, state))
        if isinstance(owner, Known):
            return self._container_method(owner.value, name, args, state)
        if isinstance(owner, Characters) and owner.text is not None and args and name in ("issubset", "isdisjoint",
                                                                                         "difference", "intersection"):
            test = self._set_test(ast.Sub() if name in ("issubset", "difference") else ast.BitAnd(), owner, args[0], state)
            return None if test is None else test.negated() if name.startswith("is") else test
        if not isinstance(owner, Text) or name not in STR_ONLY:
            return None
        if name == "join":
            return self._str_join(owner, args, state)
        if name == "format":
            return self._format(owner, args, kwargs, state)
        constant = self.plain(owner)
        if constant is not None and name != "encode":
            try:
                return self.wrap(getattr(constant, name)(*(self.python(a) for a in args)))
            except (LookupError, TypeError, ValueError):
                return self._unknown()
        if self.sure:
            state.text |= owner.vars  # only a str has these methods
        if any(isinstance(p, Odd) for p in owner.pieces):
            return Condition() if name.startswith("is") or name.endswith("with") else self._unknown(True)
        return self._str_test(owner, name, args, state) or self._str_change(owner, name, args, kwargs, state)

    def _container_method(self, value, name, args, state):
        if name == "get" and isinstance(value, dict) and args:
            try:
                return self.wrap(value.get(*(self.python(a) for a in args)))
            except (LookupError, TypeError):
                pass
            try:
                default = [self.python(args[1])] if len(args) > 1 else ["None"]
            except LookupError:
                return self._unknown()
            return self._choice([*value.values(), *default], state)
        if name in ("keys", "values") and isinstance(value, dict):
            return Known(list(getattr(value, name)()))
        if name == "issuperset" and args and (isinstance(args[0], Characters) or isinstance(args[0], Text)):
            text = args[0].text if isinstance(args[0], Characters) else args[0]
            chars = self._char_set(value)
            return self._only(text, chars) if text is not None and chars is not None else Condition()
        if name in ("union", "copy") and isinstance(value, (set, frozenset)):
            try:
                return Known(set(value).union(*(self.python(a) for a in args)))
            except (LookupError, TypeError):
                return self._unknown()
        return None

    def _str_test(self, text, name, args, state):
        z, known = text.z(), {"text": text.vars}

        def test(formula, letters=None, exact=True):
            return Condition(fact(formula, text, letters, **known),
                             fact(z3.Not(formula), text, **known) if exact else Facts(**known))
        if name in CHAR_TESTS or name in ("isprintable", "isascii"):
            letters = {c for c in LETTERS if getattr(c, name)()}
            return test(z3.InRe(z, z3.Plus(one_of(letters)) if name in CHAR_TESTS else many(letters)), letters)
        if name in ("islower", "isupper"):
            other = "isupper" if name == "islower" else "islower"
            letters = {c for c in LETTERS if not getattr(c, other)() and (c.isascii() or not c.istitle())}
            return test(z3.InRe(z, many(letters)), letters, exact=False)
        if name == "isidentifier":
            letters = {c for c in LETTERS if ("a" + c).isidentifier()}
            return test(z3.InRe(z, then(one_of({c for c in LETTERS if c.isidentifier()}), many(letters))), letters)
        if name == "istitle":
            return Condition(Facts(**known), Facts(**known))
        if name in ("startswith", "endswith"):
            try:
                options = self.python(args[0]) if len(args) == 1 else None
            except LookupError:
                options = None
            options = options if isinstance(options, tuple) else (options,)
            if self._has_odd(options) or not all(isinstance(o, str) for o in options):
                return Condition(Facts(**known), Facts(**known))
            ends = [z3.Re(z3.StringVal(o)) for o in options]
            return test(z3.InRe(z, either(*(then(e, ANYTHING) if name == "startswith" else then(ANYTHING, e)
                                            for e in ends))))
        return None

    def _str_change(self, text, name, args, kwargs, state):
        letters = self.letters(text, state)
        constants = []
        for a in args:
            constant = self.plain(a)
            constants.append(constant if constant is not None else a.value if isinstance(a, Known) else None)
        if name in ("strip", "lstrip", "rstrip"):
            removed = SPACE if not args or constants[0] is None else frozenset(constants[0])
            return text if not letters & removed else state.new(letters=letters)
        if name in CASE:
            changed = {x for c in letters for f in ("lower", "upper", "title", "casefold", "swapcase")
                       for x in getattr(c, f)() if x != c} if name in ("title", "capitalize", "swapcase") else \
                {x for c in letters for x in getattr(c, name)() if x != c}
            if not changed:
                return text
            out = {x for c in letters for x in getattr(c, name)()} | (letters | changed if name in (
                "title", "capitalize", "swapcase") else set())
            if any(not c.isascii() for c in letters):  # U+017F lower-cases to "s", and there are more like it
                out |= set(string.ascii_letters) | {c for c in LETTERS if not c.isascii()}
            return state.new(letters=frozenset(out) & LETTERS)
        if name == "replace" and len(args) >= 2:
            old, new = constants[:2]
            if not isinstance(old, str) or not isinstance(new, str) or not old:
                return self._unknown(True)
            if not set(old) <= letters:
                return text  # nothing to replace
            if len(old) == 1 and len(args) == 2 and not kwargs:
                rest = letters - {old}
                return state.new(z3.Star(either(*([one_of(rest)] if rest else []), z3.Re(z3.StringVal(new)))) if new else
                                 many(rest), letters=rest | set(new))
            return state.new(letters=letters | set(new))
        if name == "translate" and args:
            table = args[0].value if isinstance(args[0], Known) else None
            if not isinstance(table, dict):
                return self._unknown(True)
            return state.new(letters=frozenset(x for c in letters for x in c.translate(table)))
        if name in ("split", "rsplit"):
            separator = constants[0] if args else None
            if not args:
                gone = SPACE
            elif isinstance(separator, str) and len(separator) == 1:
                gone = frozenset(separator)
            else:
                gone = frozenset()
            whole = len(args) < 2 and not kwargs
            return Strings(letters - gone if whole else letters, letters - gone if name == "split" or whole else letters,
                           source=text if whole and args and gone else None, separator=gone)
        if name == "partition" and isinstance(constants[0] if constants else None, str):
            return Strings(letters, letters - set(constants[0]) if len(constants[0]) == 1 else letters)
        if name in ("splitlines", "rpartition"):
            gone = set("\n\r\v\f\x1c\x1d\x1e") if name == "splitlines" and not args and not kwargs else set()
            return Strings(letters - gone, letters - gone)
        if name in ("removeprefix", "removesuffix", "expandtabs"):
            return state.new(letters=letters | {" "})
        if name in ("zfill", "ljust", "rjust", "center"):
            return state.new(letters=letters | set("0+- ") | set("".join(c for c in constants if isinstance(c, str))))
        return self._unknown(name != "encode")

    def _str_join(self, glue, args, state):
        between = self.plain(glue)
        items = args[0] if args else None
        if between is None:
            return self._unknown(True)
        if isinstance(items, (Characters, Strings)):
            return state.new(letters=items.letters | set(between))
        if isinstance(items, Text) and not between and self._certain(items, state):
            return items
        try:
            return Text((between.join(self.python(items)),))
        except (LookupError, TypeError):
            return self._unknown(True)

    def _format(self, template, args, kwargs, state):
        source = self.plain(template)
        if source is None:
            return self._unknown(True)
        try:
            fields = list(string.Formatter().parse(source))
        except ValueError:
            return self._unknown(True)
        out, auto = Text(), 0
        for literal, field, spec, conversion in fields:
            out += Text((literal,))
            if field is None:
                continue
            if field == "":
                field, auto = str(auto), auto + 1
            value = args[int(field)] if field.isdigit() and int(field) < len(args) else kwargs.get(field)
            out += self._unknown(True) if value is None or spec or conversion else self.text(value, state)
        return out

    # ------------------------------------------------- functions of this file --
    def _helper(self, fn, args, kwargs, state):
        """What a function of the same file returns, and what follows from its not raising an error."""
        from aiverify.detectors.proof.paths import follow
        if self.depth >= 3 or fn.decorator_list or fn.args.vararg or fn.args.kwarg or \
                any(isinstance(n, (ast.Yield, ast.YieldFrom, ast.Global, ast.Nonlocal)) for n in walk(fn)):
            return None
        params = [p.arg for p in fn.args.posonlyargs + fn.args.args]
        env = dict(zip(params, args))
        env.update({k: v for k, v in kwargs.items() if k in params or k in [p.arg for p in fn.args.kwonlyargs]})
        defaults = [*zip(params[len(params) - len(fn.args.defaults):], fn.args.defaults),
                    *((p.arg, d) for p, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults) if d is not None)]
        for name, default in defaults:
            if name not in env:
                env[name] = self.constant_value(default) or self._unknown()
        if len(args) > len(params) or any(p not in env for p in params):
            return None
        start = State(env, state.facts, state.text, state.ours, state.limits)
        returns = follow(self.module, self.solver, fn.body, start, self.depth + 1)
        if not returns or len(returns) > 32:
            return None
        cases = [(Facts(s.facts[len(state.facts):], s.text - state.text, s.ours - state.ours,
                        tuple(s.limits.items())), v) for s, v in returns]
        result = self._returned(cases, state)
        if self.sure:  # the call came back, so one of these paths was taken
            certain = cases[0][0]
            for facts, _ in cases[1:]:
                certain = certain | facts
            state.learn(certain)
        return result

    def _returned(self, cases, state):
        if len(cases) == 1:
            facts, value = cases[0]
            if isinstance(value, Condition):
                return Condition(facts & value.yes, facts & value.no)
            if not self.sure and isinstance(value, Text):
                return self._merge(cases, state)
            return value
        if all(isinstance(v, Condition) or isinstance(v, Known) and not isinstance(v.value, CONTAINERS) for _, v in cases):
            yes = no = NEVER
            for facts, value in cases:
                c = self.truth(value)
                yes, no = yes | (NEVER if c.yes.impossible else facts & c.yes), no | (NEVER if c.no.impossible else facts & c.no)
            return Condition(yes, no)
        return self._merge(cases, state)


__all__ = ["CONTROL", "GiveUp", "Odd", "Reader", "Unknown"]
