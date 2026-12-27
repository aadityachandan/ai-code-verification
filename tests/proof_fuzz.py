"""Random programs that check or clean an input in some way. Whenever the prover calls one safe, it
is run for real on many inputs, and none of them may leave its place.

    python tests/proof_fuzz.py 3000 [seed]     # a long run; the test suite does a short one
"""

from __future__ import annotations

import ast
import html
import os
import random
import re
import shlex
import string
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from aiverify.detectors.proof import Prover  # noqa: E402

CHARS = ["abc.", string.ascii_lowercase + ".", string.ascii_letters + string.digits, "0123456789", "abc;", ";&|", ";|&$`<>\n",
         "'\"", "'", "<>", "\\/:", string.ascii_letters + string.digits + "_-. ", "\\'", string.punctuation, "a-z", " \t"]
WORDS = [";", "'", "..", "/", "//", "<", "\\", "script", ".example.com", "ab", "10.", "x", "-", " ", "\n", "&&", "https://", "ſ"]
REGEXES = [r"[a-z]+", r"\w+", r"[\w.-]+", r"^\w+$", r"^[a-z.]+\Z", r"[^\w.]", r"[;&|]", r"\d+", r"^\d+$", r"[a-z]+\.txt", r"\s", r"[^a-z0-9]",
           r"^(\w+\.)+com$", r"a|b|;", r"^a$|^b;$", r"[a-z]{1,8}", r"\w{2,60}", r"^[^'\\]*$", r"(?i)[a-z]+", r".*", r"\bab\b", r"(?!;)\w+", r"\D",
           r"/\w*", r"^/(?!/)", r"[^<>]*", r"\W+", r"[\x00-\x1f]", r"['\"]", r"(ab|cd)+;?", r"[a-z]*?", r"x{0,50}", r"^$", r"[^\d.]", r"(a)\1"]
SINKS = {
    "shell": ("CommandInjection", "os.system('ping ' + v)", lambda v: re.fullmatch(
        r"(?:[^\x00-\x7f]|[A-Za-z0-9_@%+=:,./-]|[\x00-\x08\x0e-\x1b\x7f]|'[^']*'|\"'\")*", v)),
    "quoted": ("CommandInjection", "os.system(f'ping \"{v}\"')", lambda v: not re.search(r'["$`\\!]', v)),
    "sql": ("SQLInjection", "db.execute(\"SELECT a FROM t WHERE n = '\" + v + \"'\")", lambda v: re.fullmatch(r"(?:[^']|'')*", v)),
    "number": ("SQLInjection", "db.execute('SELECT a FROM t WHERE n = %s' % v)", lambda v: _number(v)),
    "path": ("PathTraversal", "open(os.path.join('up', v))", lambda v: not re.search(r"[/\\:]", v)),
    "folder": ("PathTraversal", "open(f'up/{v}/x')", lambda v: not re.search(r"[/\\]", v) and v not in ("", ".", "..")),
    "html": ("XSSRisk", "Markup('<p>' + v + '</p>')", lambda v: "<" not in v),
    "attribute": ("XSSRisk", "Markup(f'<b title=\"{v}\">')", lambda v: '"' not in v),
    "redirect": ("OpenRedirect", "redirect(v)", lambda v: v == "/" or re.fullmatch(r"/[^/\\\x00-\x1f\x7f][^\x00-\x1f\x7f]*", v)),
    "eval": ("EvalTainted", "eval(v)", lambda v: all(c.isdecimal() or c.isspace() or c in "+-*/%()." for c in v)),
}
HEADER = "import html, os, re, shlex, string\nimport sqlite3\nfrom flask import redirect\nfrom markupsafe import Markup\n"


def _number(v):
    try:
        float(v)
        return True
    except ValueError:
        return bool(re.fullmatch(r"\s*[+-]?[\d.]*\s*", "".join("1" if c.isnumeric() else c for c in v))) and any(c.isnumeric() for c in v)


class Maker:
    def __init__(self, rng):
        self.r = rng
        self.names = 0

    def condition(self, v="v", depth=0):
        r = self.r
        kind = r.randrange(13 if depth < 2 else 10)
        chars, word, regex = repr(r.choice(CHARS)), repr(r.choice(WORDS)), repr(r.choice(REGEXES))
        if kind == 0:
            return r.choice([f"set({v}) - set({chars})", f"set({v}) & set({chars})", f"set({v}) <= set({chars})",
                             f"set({chars}).issuperset({v})", f"set({v}).isdisjoint({chars})"])
        if kind in (1, 2, 3):
            how = r.choice(["fullmatch", "match", "search", "search", "findall"])
            flags = r.choice(["", "", "", ", re.M", ", re.I", ", re.A", ", re.S | re.M"])
            test = f"re.{how}({regex}, {v}{flags})"
            return test if how == "findall" else r.choice([test, f"{test} is not None", f"bool({test})", f"{test} is None"])
        if kind == 4:
            return r.choice([f"any(c in {v} for c in {chars})", f"all(c in {chars} for c in {v})", f"any(c in {chars} for c in {v})",
                             f"all(c.isalnum() or c in {chars} for c in {v})", f"all(ord(c) < 128 and c != {word} for c in {v})",
                             f"all(p.isalnum() for p in {v}.split('.'))", f"any(w in {v} for w in ({word}, ';', '\\''))"])
        if kind == 5:
            return f"{word} in {v}"
        if kind == 6:
            return f"{v}." + r.choice(["isalnum", "isdigit", "isidentifier", "isprintable", "isascii", "isalpha", "islower", "isspace",
                                      "isdecimal", "isnumeric", "isupper"]) + "()"
        if kind == 7:
            return r.choice([f"{v}.startswith({word})", f"{v}.endswith({word})", f"{v}.startswith(({word}, '/'))"])
        if kind == 8:
            return r.choice([f"{v} in ('a', 'b;', '/home')", f"{v} == {word}", f"{v} in {{'a': 1, 'x.y': 2}}", f"{v} in 'abc;'"])
        if kind == 9:
            return r.choice([f"len({v}) < 9", f"{v}", f"{v}.strip() == {v}", f"os.path.basename({v}) == {v}", f"shlex.quote({v}) == {v}"])
        a, b = self.condition(v, depth + 1), self.condition(v, depth + 1)
        return [f"not ({a})", f"({a}) and ({b})", f"({a}) or ({b})"][kind - 10]

    def statement(self):
        r = self.r
        chars, word, regex = repr(r.choice(CHARS)), repr(r.choice(WORDS)), repr(r.choice(REGEXES))
        kind = r.randrange(24)
        c = self.condition()
        if kind < 9:
            return f"if {r.choice(['', 'not '])}({c}):\n    raise ValueError"
        self.names += 1
        n = self.names
        return [
            lambda: f"v = v.replace({word}, {r.choice(['', '_', ' ', chr(39) * 2, '&lt;', '..'])!r})",
            lambda: f"v = re.sub({regex}, {r.choice(['', '_', ';'])!r}, v)",
            lambda: "v = v." + r.choice(["strip", "lower", "upper", "title", "casefold", "swapcase"]) + "()",
            lambda: r.choice([f"v = v.split({word})[0]", f"v = v.partition({word})[0]", f"v = v.split({word})[-1]", "v = v[:5]", "v = v[1:]",
                              "v = (v.splitlines() or [''])[0]", f"v = v.rsplit({word}, 1)[0]", f"v = v.strip({chars})"]),
            lambda: f"v = ''.join(c for c in v if c.isalnum() or c in {chars})",
            lambda: r.choice(["v = {'a': 'x', 'b': 'y z'}.get(v, 'q')", "v = {'a': 'x'}.get(v, v)", "v = str(int(v))",
                              "v = html.escape(v)", "v = shlex.quote(v)", "v = os.path.basename(v)", "v = html.escape(v, quote=False)"]),
            lambda: f"v = v if {c} else {r.choice(['x', 'a;b'])!r}",
            lambda: f"while {word} in v:\n    v = v.replace({word}, '')",
            lambda: f"for c in v:\n    if {r.choice(['not ', ''])}(c in {chars} or c.isdigit()):\n        raise ValueError",
            lambda: f"def ok{n}(x):\n    return {self.condition('x')}\nif not ok{n}(v):\n    raise ValueError",
            lambda: f"def clean{n}(x):\n    if {self.condition('x')}:\n        return {r.choice(['None', 'x.lower()', repr('safe')])}\n"
                    f"    return x\nv = clean{n}(v)\nif v is None:\n    raise ValueError",
            lambda: "try:\n    int(v)\nexcept ValueError:\n    " + r.choice(["raise", "pass", "v = '0'"]),
            lambda: r.choice(["v = f'{v}'", "v = '%s' % v", "v = '{}'.format(v)", "v = '_' + v", "v = v + '_'", "v = v or 'x'"]),
            lambda: f"try:\n    if {c}:\n        raise KeyError\n    v = v.lower()\nexcept KeyError:\n    v = 'x'",
            lambda: f"m = re.fullmatch({regex}, v)\nif not m:\n    raise ValueError\nv = m.group(0)",
        ][kind - 9]()

    def program(self):
        return "\n".join(self.statement() for _ in range(self.r.choice([1, 1, 2, 2, 3])))


def inputs(rng, program, count):
    pieces = [w for w in re.findall(r"'((?:[^'\\]|\\.)*)'", program) if len(w) < 20] + WORDS + ["a", "b", "1", "Z", "_", "é", "²", "٣", "\u2028"]
    special = ";&|$`<>\n'\"\\/ .:-\t\r\0#(){}"
    for i in range(count):
        parts = [rng.choice([rng.choice(pieces), rng.choice(special), chr(rng.randrange(0x80, 0x3000)), rng.choice("ab1.")])
                 for _ in range(rng.randrange(1, 5))]
        yield "".join(parts)
    yield from ["", "a", "a;", "a'b", "/home", "//x", "/x", "a\n", "1", "1\n", " 1 ", "..", "-a", "<b", "a b", "ſcript", "x" * 45 + ";"]


def check(seed: int, count: int = 250):
    """(proven?, an input that disproves the proof or None, the program)"""
    rng = random.Random(seed)
    body = Maker(rng).program()
    kind, call, fine = SINKS[rng.choice(sorted(SINKS))]
    maybe_list = rng.random() < 0.15  # JSON: the "string" may be a list
    source = HEADER + ("v = data['v']\n" if maybe_list else "v = input()\n") + body + "\n" + call + "\n"
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False, None, source
    node = next(n for n in ast.walk(tree) if isinstance(n, ast.Call) and ast.unparse(n) == ast.unparse(ast.parse(call).body[0].value))
    if Prover(tree).prove(node, kind) is None:
        return False, None, source
    code = compile(body, "program", "exec")
    printed = "f'" in call or "%" in call
    own = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant)}  # the program's own values are trusted
    for value in inputs(rng, body, count):
        for v in (value, [value]) if maybe_list else (value,):
            ns = {"re": re, "os": os, "html": html, "shlex": shlex, "string": string, "v": v}
            try:
                exec(code, ns)  # noqa: S102 - programs made above
            except Exception:  # noqa: BLE001 - the input was refused
                continue
            result = ns["v"]
            if not isinstance(result, str):
                if not printed:
                    continue  # "ping " + a list raises an error
                result = str(result)
            if result not in own and not fine(result):
                return True, v, source
    return True, None, source


def main():
    from concurrent.futures import ProcessPoolExecutor
    count, seed = int(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 0
    proven = wrong = 0
    with ProcessPoolExecutor(5) as ex:
        for ok, disproof, source in ex.map(check, range(seed, seed + count), chunksize=25):
            proven += ok
            if disproof is not None:
                wrong += 1
                if wrong <= 6:
                    print(f"WRONG for {disproof!a}\n{source[len(HEADER):]}".encode("ascii", "backslashreplace").decode())
    print(f"{count} programs, {proven} proven safe, {wrong} of them wrongly")


if __name__ == "__main__":
    main()
