"""What the prover knows about a value: unknown strings, text built from them, and conditions."""

from __future__ import annotations

from dataclasses import dataclass, field

import z3

from aiverify.detectors.proof.languages import ANYTHING, LETTERS, NOTHING, many


class Var:
    """A string the code does not fix, such as a request parameter."""

    __slots__ = ("z", "is_text", "letters")

    def __init__(self, is_text: bool = False, letters: frozenset = LETTERS):
        self.z = z3.FreshConst(z3.StringSort(), "input")
        self.is_text = is_text  # certainly a str (request.args["x"]), not perhaps a list (request.json["x"])
        self.letters = letters  # characters it can contain, as known when it was made


@dataclass(frozen=True)
class Text:
    """A string: constant pieces and Vars in order."""

    pieces: tuple = ()
    joined: bool = False  # built by a path join, where an absolute part replaces what is before it

    @property
    def constant(self) -> str | None:
        return "".join(self.pieces) if all(isinstance(p, str) for p in self.pieces) else None

    @property
    def var(self) -> Var | None:
        """The Var when the text is nothing else."""
        rest = [p for p in self.pieces if p != ""]
        return rest[0] if len(rest) == 1 and isinstance(rest[0], Var) else None

    @property
    def vars(self) -> frozenset:
        return frozenset(p for p in self.pieces if isinstance(p, Var))

    def __add__(self, other: "Text") -> "Text":
        return Text(self.pieces + other.pieces, self.joined or other.joined)

    def z(self):
        parts = [p.z if isinstance(p, Var) else z3.StringVal(p) for p in self.pieces if p != ""]
        return z3.Concat(*parts) if len(parts) > 1 else parts[0] if parts else z3.StringVal("")

    def ascii(self) -> bool:
        return all(isinstance(p, Var) or p.isascii() for p in self.pieces)


@dataclass(frozen=True)
class Known:
    """A constant that is not a str: a number, None, or a collection of constants."""
    value: object


@dataclass(frozen=True)
class Regex:
    source: str
    flags: int


@dataclass(frozen=True)
class Number:
    """The result of int(...): prints as digits."""


@dataclass(frozen=True)
class Characters:
    """set(text) or list(text), or the characters of `text` that a comprehension keeps."""
    text: Text | None
    letters: frozenset


@dataclass(frozen=True)
class Strings:
    """A list of strings made of these letters, such as text.split(",")."""
    letters: frozenset
    first: frozenset                     # letters of element 0
    source: "Text | None" = None         # the text whose parts these are, all of them,
    separator: frozenset = frozenset()   # and what stood between them
    found: "Condition | None" = None     # for re.findall(): is the list non-empty?


@dataclass(frozen=True)
class Facts:
    """What is certain once a condition has gone one way."""

    formulas: tuple = ()               # of (Z3 formula, Vars it is about)
    text: frozenset = frozenset()      # Vars that are str: anything else would have raised an error
    ours: frozenset = frozenset()      # Vars that equal one of the program's own constants
    letters: tuple = ()                # of (Var, characters it can contain at most)

    def __and__(self, other: "Facts") -> "Facts":
        return Facts(self.formulas + other.formulas, self.text | other.text, self.ours | other.ours,
                     self.letters + other.letters)

    def limits(self) -> dict:
        """Var -> the characters that remain possible."""
        out = {}
        for var, letters in self.letters:
            out[var] = out.get(var, var.letters) & letters
        return out

    def __or__(self, other: "Facts") -> "Facts":
        formulas = ()
        if self.formulas and other.formulas:
            formulas = ((z3.Or(z3.And(*(f for f, _ in self.formulas)), z3.And(*(f for f, _ in other.formulas))),
                         frozenset().union(*(v for _, v in self.formulas + other.formulas))),)
        if self.impossible:
            return other
        if other.impossible:
            return self
        a, b = self.limits(), other.limits()
        return Facts(formulas, self.text & other.text, self.ours & other.ours,
                     tuple((v, a[v] | b[v]) for v in a.keys() & b.keys()))

    @property
    def impossible(self) -> bool:
        return any(z3.is_false(f) for f, _ in self.formulas)


NEVER = Facts(((z3.BoolVal(False), frozenset()),))


@dataclass(frozen=True)
class Condition:
    yes: Facts = field(default_factory=Facts)
    no: Facts = field(default_factory=Facts)
    match_of: Text | None = None  # for the result of re.fullmatch(...): the text that was searched,
    whole: bool = False           # and whether the match is all of it

    def negated(self) -> "Condition":
        return Condition(self.no, self.yes)

    @staticmethod
    def of(value: bool) -> "Condition":
        return Condition(Facts(), NEVER) if value else Condition(NEVER, Facts())


@dataclass(frozen=True)
class Unknown:
    is_text: bool = False


def fact(formula, about: Text, letters=None, **kw) -> Facts:
    """`letters`: what the text consists of at most, if the formula limits that."""
    limits = tuple((v, frozenset(letters)) for v in about.vars) if letters is not None else ()
    return Facts(((formula, about.vars),), letters=limits, **kw)


class State:
    """One path through the code: variables, and everything the path has established."""

    def __init__(self, env=None, facts=(), text=frozenset(), ours=frozenset(), limits=None):
        self.env, self.facts, self.text, self.ours = dict(env or {}), tuple(facts), text, ours
        self.limits = dict(limits or {})  # Var -> characters it can contain at most, where less than Var.letters

    def copy(self) -> "State":
        return State(self.env, self.facts, self.text, self.ours, self.limits)

    def learn(self, facts: Facts) -> "State":
        for var, letters in facts.limits().items():
            self.limits[var] = self.limits.get(var, var.letters) & letters
        self.facts += facts.formulas
        self.text |= facts.text
        self.ours |= facts.ours
        return self

    def knowing(self, facts: Facts) -> "State | None":
        """A copy for the branch where `facts` hold, or None if it can never be taken."""
        return None if facts.impossible else self.copy().learn(facts)

    def new(self, language=None, ours=False, letters=None) -> Text:
        """Text that is only known to be in `language`, or to be made of `letters`."""
        var = Var(True, letters if letters is not None else LETTERS)
        if language is None and letters is not None and letters != LETTERS:
            language = many(letters)
        if language is not None:
            self.facts += ((z3.InRe(var.z, language), frozenset({var})),)
        if ours:
            self.ours |= {var}
        return Text((var,))

    def about(self, wanted: frozenset) -> list:
        """What is known about these Vars, directly or through other Vars."""
        chosen, wanted, before = [], set(wanted), None
        while before != len(wanted):
            before = len(wanted)
            chosen = [(f, v) for f, v in self.facts if v & wanted or not v]
            for _, v in chosen:
                wanted |= v
        return [f for f, _ in chosen] + [z3.InRe(v.z, ANYTHING) for v in wanted] if chosen else []

    def letters_of(self, text: Text) -> frozenset:
        """Every character that can occur in the text on this path."""
        return frozenset().union(*(self.limits.get(p, p.letters) if isinstance(p, Var) else p for p in text.pieces))


__all__ = ["Characters", "Condition", "Facts", "Known", "NEVER", "NOTHING", "Number", "Regex", "State", "Strings",
           "Text", "Unknown", "Var", "fact"]
