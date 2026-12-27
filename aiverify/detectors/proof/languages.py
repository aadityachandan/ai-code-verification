"""Sets of strings as Z3 regular languages, and Python's `re` patterns translated into them.

Python's character tests (`str.isalnum()`, `\\w`, ...) treat the 1.1 million code points in only a
few ways. ASCII is kept as it is; every group of other characters that all tests treat alike is
represented by one member. What holds for all strings over these LETTERS holds for all strings, as
long as the analysed code does not name a non-ASCII character itself (then nothing is concluded).
"""

from __future__ import annotations

import functools
import re

import z3

try:
    from re import _compiler, _parser
    from re import _constants as C
except ImportError:  # Python 3.10
    import sre_compile as _compiler
    import sre_constants as C
    import sre_parse as _parser

GROUPS = ("\x80\u01bb\xa1\xaa\xb7\xc0\xbc\u0660\u16ee\xb2\u24b6\u3405\u01c5\u24d0\x85\u2e2f\u2160\u2170"
          "\u1369\u0e33\u1885\u0345\u037a")
FOLDED = "\u0130\u0131\u017f\u212a"  # these equal i, s or k when case is ignored
LETTERS = frozenset(map(chr, range(128))) | frozenset(GROUPS + FOLDED)
CONTROL = frozenset(map(chr, [*range(32), 127]))
DIGITS = frozenset("0123456789")

RE = z3.ReSort(z3.StringSort())
EPSILON = z3.Re("")
NOTHING = z3.Empty(RE)
MAX_LOOP = 40  # larger {m,n} counts are approximated, on the safe side in both directions


def one_of(letters):
    """Exactly one character out of `letters`."""
    ranges = []
    for code in sorted(map(ord, letters)):
        if ranges and code == ranges[-1][1] + 1:
            ranges[-1][1] = code
        else:
            ranges.append([code, code])
    return either(*(z3.Range(chr(a), chr(b)) for a, b in ranges))


def many(letters):
    """Any number of characters out of `letters`."""
    return z3.Star(one_of(letters)) if letters else EPSILON


def either(*languages):
    if not languages:
        return NOTHING
    return z3.Union(*languages) if len(languages) > 1 else languages[0]


def then(*languages):
    languages = [x for x in languages if x is not EPSILON]
    if not languages:
        return EPSILON
    return z3.Concat(*languages) if len(languages) > 1 else languages[0]


ANYTHING = many(LETTERS)


@functools.lru_cache(maxsize=1024)
def pattern(source: str, flags: int, how: str):
    """(more, fewer, letters) for re.<how>(source, text, flags): a language that contains every matching
    text, one that contains only matching texts, and the characters matching texts are made of. The first
    two are equal unless the pattern uses something without an exact translation, such as a look-ahead."""
    if not source.isascii():
        return ANYTHING, NOTHING, LETTERS
    try:
        tree = _parser.parse(source, flags)
    except (re.error, OverflowError, RecursionError):
        return ANYTHING, NOTHING, LETTERS
    found = [_search(alternative, tree.state, how) for alternative in _alternatives(list(tree))]
    return either(*(x[0] for x in found)), either(*(x[1] for x in found)), frozenset().union(*(x[2] for x in found))


def class_of(source: str, flags: int) -> frozenset | None:
    """The characters X when the pattern is one character class X, X+ or X*; else None."""
    if not source.isascii():
        return None
    try:
        tree = _parser.parse(source, flags)
    except re.error:
        return None
    items = list(tree)
    while len(items) == 1 and (items[0][0] is C.SUBPATTERN or _is_loop(items[0]) and items[0][1][:2] in (
            (1, C.MAXREPEAT), (0, C.MAXREPEAT))):
        items = list(items[0][1][-1])
    if len(items) == 1 and items[0][0] in (C.LITERAL, C.NOT_LITERAL, C.ANY, C.IN):
        return _class(items[0], tree.state)
    if len(items) == 1 and items[0][0] is C.BRANCH:  # a|b|c
        parts = [list(p) for p in items[0][1][1]]
        if all(len(p) == 1 and p[0][0] in (C.LITERAL, C.NOT_LITERAL, C.ANY, C.IN) for p in parts):
            return frozenset().union(*(_class(p[0], tree.state) for p in parts))
    return None


def _is_loop(item):
    return item[0] in (C.MAX_REPEAT, C.MIN_REPEAT)


def _alternatives(items) -> list[list]:
    """`^a$|^b$` as [^a$, ^b$], so that each one can be anchored on its own."""
    for i, (op, arg) in enumerate(items):
        if op is C.BRANCH and len(arg[1]) <= 16 and any(o is C.AT for alt in arg[1] for o, _ in alt):
            return [x for alt in arg[1] for x in _alternatives([*items[:i], *alt, *items[i + 1:]])]
        if op is C.SUBPATTERN and not arg[1] and not arg[2] and any(
                o is C.AT or o is C.BRANCH and any(p is C.AT for alt in a[1] for p, _ in alt) for o, a in arg[-1]):
            return _alternatives([*items[:i], *arg[-1], *items[i + 1:]])
    return [items]


def _search(items, state, how):
    multiline = state.flags & re.MULTILINE
    begin = end = None
    while items and items[0][0] is C.AT and items[0][1] in (C.AT_BEGINNING, C.AT_BEGINNING_STRING):
        begin, items = items[0][1], items[1:]
    while items and items[-1][0] is C.AT and items[-1][1] in (C.AT_END, C.AT_END_STRING):
        end, items = items[-1][1], items[:-1]
    more, fewer = _sequence(items, state)
    newline = z3.Re("\n")
    head = tail = EPSILON
    if how == "search":
        if begin is None:
            head = ANYTHING
        elif begin is C.AT_BEGINNING and multiline:
            head = z3.Option(then(ANYTHING, newline))
    if how != "fullmatch":
        if end is None:
            tail = ANYTHING
        elif end is C.AT_END:  # `$` also matches before a final newline
            tail = z3.Option(then(newline, ANYTHING) if multiline else newline)
    letters = _letters(items, state)
    if head is not EPSILON or tail is ANYTHING or end is C.AT_END and multiline:
        letters = LETTERS
    elif tail is not EPSILON:
        letters |= {"\n"}
    return then(head, more, tail), then(head, fewer, tail), letters


def _letters(items, state) -> frozenset:
    out = frozenset()
    for op, arg in items:
        if op in (C.LITERAL, C.NOT_LITERAL, C.ANY, C.IN):
            out |= _class((op, arg), state)
        elif op is C.SUBPATTERN and not arg[1] and not arg[2] or op in (C.MAX_REPEAT, C.MIN_REPEAT):
            out |= _letters(arg[-1], state)
        elif op is C.BRANCH:
            out = out.union(*(_letters(alternative, state) for alternative in arg[1]))
        elif op not in (C.AT, C.ASSERT, C.ASSERT_NOT):
            return LETTERS
    return out


def _sequence(items, state):
    pairs = [_item(i, state) for i in items]
    return then(*(a for a, _ in pairs)), then(*(b for _, b in pairs))


def _item(item, state):
    op, arg = item
    if op in (C.LITERAL, C.NOT_LITERAL, C.ANY, C.IN):
        language = one_of(_class(item, state))
        return language, language
    if op is C.SUBPATTERN and not arg[1] and not arg[2]:
        return _sequence(arg[-1], state)
    if op is C.BRANCH:
        pairs = [_sequence(alternative, state) for alternative in arg[1]]
        return either(*(a for a, _ in pairs)), either(*(b for _, b in pairs))
    if _is_loop(item):
        low, high, body = arg
        more, fewer = _sequence(body, state)
        if high is C.MAXREPEAT and low <= MAX_LOOP:
            return then(*[more] * low, z3.Star(more)), then(*[fewer] * low, z3.Star(fewer))
        if high is not C.MAXREPEAT and high <= MAX_LOOP:
            return z3.Loop(more, low, high), z3.Loop(fewer, low, high)
        if low <= MAX_LOOP:
            return then(*[more] * low, z3.Star(more)), z3.Loop(fewer, low, MAX_LOOP)
        return z3.Star(more), NOTHING
    if op in (C.AT, C.ASSERT, C.ASSERT_NOT):
        return EPSILON, NOTHING  # \b, look-ahead, look-behind: only narrow what matches
    return ANYTHING, NOTHING     # back-references, atomic groups, inline flags


def _class(item, state) -> frozenset:
    """Asked of Python's own regex engine, so flags and Unicode rules are exactly right."""
    single = _compiler.compile(_parser.SubPattern(state, [item]), state.flags & ~re.DEBUG)
    return frozenset(c for c in LETTERS if single.fullmatch(c))
