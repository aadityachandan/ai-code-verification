"""Z3 proofs that a finding is harmless: what they accept, and above all what they must not."""

import ast
import re
import sys

import pytest

pytest.importorskip("z3")

from aiverify.analyzer.engine import detect_issues  # noqa: E402
from aiverify.detectors import proof  # noqa: E402
from aiverify.detectors.proof.languages import LETTERS, pattern  # noqa: E402
from tests.proof_fuzz import check  # noqa: E402

HEADER = "import html, os, re, shlex, sqlite3, string\nfrom flask import abort, redirect, request\n"
STOP = "raise ValueError"
SHELL = "v = input()\n{}\nos.system('ping -c 1 ' + v)\n"
QUOTED = "cur = sqlite3.connect('a').cursor()\nv = input()\n{}\ncur.execute(\"SELECT * FROM u WHERE name = '\" + v + \"'\")\n"
NUMBER = "cur = sqlite3.connect('a').cursor()\nv = input()\n{}\ncur.execute(f'SELECT * FROM u WHERE id = {{v}}')\n"
VIEW = "def view():\n    v = request.args['v']\n    {}\n    "
PATH = VIEW + "return open(os.path.join('uploads', v)).read()\n"
FOLDER = VIEW + "return open('users/' + v + '/key').read()\n"
PAGE = VIEW + "return '<p>' + v + '</p>'\n"
LINK = VIEW + "return f'<a href=\"{{v}}\">x</a>'\n"
REDIRECT = VIEW + "return redirect(v)\n"
JSON = "def view():\n    v = request.json['v']\n    {}\n    os.system(f'ping {{v}}')\n"


def proven(template, check_code):
    code = HEADER + template.format(check_code)
    kind = {SHELL: "CommandInjection", JSON: "CommandInjection", QUOTED: "SQLInjection", NUMBER: "SQLInjection",
            PATH: "PathTraversal", FOLDER: "PathTraversal", PAGE: "XSS", LINK: "XSS", REDIRECT: "OpenRedirect"}[template]
    call = {"CommandInjection": "os.system", "SQLInjection": "cur.execute", "PathTraversal": "open",
            "OpenRedirect": "redirect"}.get(kind)
    tree = ast.parse(code)
    node = next(n for n in ast.walk(tree) if (isinstance(n, ast.Call) and ast.unparse(n.func) == call
                                              if call else isinstance(n, ast.Return) and "<" in ast.unparse(n)))
    return proof.Prover(tree).prove(node, kind) is not None


@pytest.mark.parametrize("template, code", [
    (SHELL, f"if set(v) - set('abc.'):\n    {STOP}"),
    (SHELL, f"if not set(v) <= set(string.ascii_letters + string.digits):\n    {STOP}"),
    (SHELL, "v = re.sub(r'[^A-Za-z0-9.]', '', v)"),
    (SHELL, "v = {'a': 'x', 'b': 'y'}.get(v, 'a.example')"),
    (SHELL, f"if not v.isalnum():\n    {STOP}"),
    (SHELL, f"for c in v:\n    if c not in string.ascii_letters:\n        {STOP}"),
    (SHELL, "v = ''.join(c for c in v if c.isalnum() or c in '-_')"),
    (SHELL, "v = v.strip().lower()\nif not all(c in string.ascii_lowercase + '.' for c in v):\n    exit()"),
    (SHELL, "ok = re.fullmatch(r'[\\w.]+', v)\nif ok is None:\n    exit()"),
    (SHELL, f"def clean(x):\n    if not re.fullmatch(r'[a-z]+', x):\n        {STOP}\n    return x\nv = clean(v)"),
    (SHELL, "def ok(x):\n    return bool(re.fullmatch(r'[a-z.]+', x)) and len(x) < 99\nif not ok(v):\n    exit()"),
    (SHELL, "def clean(x):\n    m = re.fullmatch(r'[a-z]+', x)\n    return m.group() if m else None\n"
            "v = clean(v)\nif v is None:\n    exit()"),
    (SHELL, "v = v if v.isdigit() else '1'"),
    (SHELL, "if not all(p.isalnum() for p in v.split('.')):\n    exit()"),
    (SHELL, "v = v.translate(str.maketrans('', '', string.punctuation + string.whitespace))"),
    (SHELL, "if re.search(r'[^\\w.]', v):\n    exit()"),
    (SHELL, "if not re.match(r'^[\\w.]+\\Z', v):\n    exit()"),
    (QUOTED, "v = v.replace(\"'\", \"''\")"),
    (QUOTED, "if \"'\" in v:\n    exit()"),
    (NUMBER, "v = str(int(v))"),
    (NUMBER, "if not v.isdigit():\n    exit()"),
    (NUMBER, "try:\n    int(v)\nexcept ValueError:\n    exit()"),
    (NUMBER, "if not (v and all(c in string.digits for c in v)):\n    exit()"),
    (PATH, "if '/' in v or '\\\\' in v or ':' in v: abort(400)"),
    (PATH, "if not re.fullmatch(r'\\w+\\.txt', v): abort(400)"),
    (FOLDER, "if not v.isidentifier(): abort(400)"),
    (PAGE, "v = v.replace('&','&amp;').replace('<','&lt;').replace('>','&gt;')"),
    (PAGE, "if '<' in v: abort(400)"),
    (LINK, "if not v.isalnum(): abort(400)"),
    (REDIRECT, "if not v.startswith('/') or v.startswith('//') or '\\\\' in v or not v.isprintable(): abort(400)"),
    (JSON, "if not isinstance(v, str) or not v.isalnum(): abort(400)"),
    (JSON, "if not re.fullmatch('[a-z]+', v): abort(400)"),
])
def test_checks_that_work_are_proven(template, code):
    assert proven(template, code)


@pytest.mark.parametrize("template, code", [
    (SHELL, f"if ';' in v:\n    {STOP}"),
    (SHELL, f"if not re.match(r'[a-z]+', v):\n    {STOP}"),
    (SHELL, "assert v.isalnum()"),                                    # gone with python -O
    (SHELL, "try:\n    int(v)\nexcept ValueError:\n    pass"),        # the error is ignored
    (SHELL, "if any(c in v for c in ';&|'):\n    exit()"),
    (SHELL, "v = v.replace(';', '')"),
    (SHELL, "if v.isalnum():\n    print('fine')"),                    # checked, and used anyway
    (SHELL, "def ok(x):\n    return bool(re.fullmatch(r'[a-z.]+', x)) or len(x) < 9\nif not ok(v):\n    exit()"),
    (SHELL, "def clean(x):\n    x.isalnum()\n    return x\nv = clean(v)"),
    (SHELL, "v = v if v.isdigit() else v + '1'"),
    (SHELL, "if not any(p.isalnum() for p in v.split('.')):\n    exit()"),
    (SHELL, "while ';' in v:\n    v = v.replace(';', '')"),
    (SHELL, "if not re.search(r'^[\\w.]+$', v, re.M):\n    exit()"),
    (SHELL, "if not re.match(r'^[\\w.]+$', v):\n    exit()"),         # `$` also matches before a final newline
    (SHELL, "with open('x') as f:\n    if not v.isalnum():\n        exit()\nv = v + f.name"),
    (SHELL, "w = v\nif not w.isalnum():\n    exit()\nv = input()"),   # another value was checked
    (QUOTED, "v = v.replace(\"'\", \"\\\\'\")"),
    (QUOTED, "v = v[:20]"),
    (NUMBER, "if not v[0].isdigit():\n    exit()"),
    (NUMBER, "if not all(c in string.digits for c in v):\n    exit()"),  # nothing at all passes too
    (NUMBER, "if not v.isidentifier():\n    exit()"),                 # WHERE id = id is true for every row
    (PATH, "if '..' in v: abort(400)"),                               # /etc/passwd
    (PATH, "if not v.endswith('.txt'): abort(400)"),
    (FOLDER, "if '/' in v or '\\\\' in v: abort(400)"),               # users/../key
    (PAGE, "v = v.replace('<script>', '')"),
    (LINK, "v = html.escape(v)"),                                     # javascript:...
    (REDIRECT, "if not v.startswith('/') or v.startswith('//'): abort(400)"),  # /\t/evil.example
    (JSON, "if ';' in v or '&' in v: abort(400)"),                    # ["a;b"] contains no ";"
])
def test_checks_that_fail_are_never_proven(template, code):
    assert not proven(template, code)


def test_backslash_matters_where_the_database_may_be_mysql():
    code = "v = input()\nv = v.replace(\"'\", \"''\")\ncur.execute(\"SELECT * FROM u WHERE name = '\" + v + \"'\")\n"
    for driver, harmless in (("sqlite3", True), ("MySQLdb", False)):
        tree = ast.parse(f"import {driver}\n{code}")
        node = next(n for n in ast.walk(tree) if isinstance(n, ast.Call) and ast.unparse(n.func) == "cur.execute")
        assert (proof.Prover(tree).prove(node, "SQLInjection") is not None) == harmless


def test_constants_only_count_while_nothing_can_change_them():
    code = "import os\nALLOWED = {'a', 'b'}\n%sv = input()\nif not all(c in ALLOWED for c in v):\n    exit()\nos.system('x ' + v)\n"
    assert not detect_issues(code % "")["issues"][0]["taint"] == "tainted"
    for change in ("ALLOWED.add(input())\n", "add = ALLOWED.add\nadd(input())\n", "def f():\n    ALLOWED.update(input())\nf()\n",
                   "B = ALLOWED\nB.add(input())\n", "ALLOWED |= set(input())\n", "fill(ALLOWED)\n"):
        assert detect_issues(code % change)["issues"][0]["taint"] == "tainted", change
    local = "import os\ndef f(v: str):\n    ok = {'a'}\n    %s\n    if set(v) - ok:\n        return\n    os.system('x ' + v)\n"
    assert detect_issues(local % "pass")["ruled_out"]
    for change in ("ok.add(';')", "g = lambda: ok.add(';'); g()", "[ok.add(c) for c in ';&']", "for c in ';&': ok.add(c)",
                   "d = {c: ok.add(c) for c in ';&'}", "f.ok = ok; f.change()", "f([ok])", "f(x=(1, ok))", "f(*ok, ok)"):
        assert not detect_issues(local % change)["ruled_out"], change


def test_the_scanner_reports_what_it_ruled_out():
    code = HEADER + SHELL.format("if set(v) - set('abc.'):\n    exit()")
    result = detect_issues(code)
    assert [r["type"] for r in result["ruled_out"]] == ["CommandInjection"]
    assert "shell command" in result["ruled_out"][0]["why"]
    assert [(i["type"], i["taint"]) for i in result["issues"]] == [("OSCommand", "clean")]  # os.system() stays a note


def test_one_safe_call_does_not_hide_an_unsafe_one_on_the_same_line():
    code = HEADER + "v = input()\nw = re.sub('[^a-z]', '', v)\nos.system('x ' + w); os.system('x ' + v)\n"
    assert any(i["type"] == "CommandInjection" for i in detect_issues(code)["issues"])


def test_large_functions_do_not_take_for_ever():
    import time
    body = "".join(f"    if v == '{i}' or len(v) > {i}:\n        w{i % 9} = v.replace('{i}', w{(i + 1) % 9})\n" for i in range(400))
    code = "import os\ndef f(v: str):\n    w0 = w1 = w2 = w3 = w4 = w5 = w6 = w7 = w8 = v\n" + body + "    os.system('x ' + w1)\n"
    start = time.monotonic()
    assert detect_issues(code)["ruled_out"] == []
    assert time.monotonic() - start < 20


def test_scanning_works_without_z3(monkeypatch):
    monkeypatch.setattr(proof, "AVAILABLE", False)
    result = detect_issues(HEADER + SHELL.format("if set(v) - set('abc.'):\n    exit()"))
    assert result["ruled_out"] == [] and result["issues"][0]["type"] == "CommandInjection"


def test_a_few_letters_stand_for_all_of_unicode():
    tests = ("isdecimal", "isdigit", "isnumeric", "isalpha", "isspace", "isprintable", "isalnum", "islower", "isupper",
             "istitle", "isidentifier")
    word, space, digit = re.compile(r"\w"), re.compile(r"\s"), re.compile(r"\d")

    def signature(c):
        return (*(getattr(c, t)() for t in tests), ("a" + c).isidentifier(), bool(word.match(c)), bool(space.match(c)),
                bool(digit.match(c)))
    known = {signature(c) for c in LETTERS if not c.isascii()}
    everything = {signature(chr(i)) for i in range(128, sys.maxunicode + 1) if not 0xD800 <= i < 0xE000}
    assert everything <= known


def test_patterns_mean_what_python_says():
    import z3
    texts = ["", "a", "ab", "a\n", "abc.1", "foo-12", "foo-12345", "x" * 50, "12x", "  7 \n", "SELECT 1", "\u017felect", "a word b",
             "a.b.com", "a;b", "a.com\n", "\u0660", "b\na\nb"]
    for source in (r"^\w+$", r"^[\w.-]+\Z", r"^a$|^b$", r"(foo|bar)-\d{2,4}", r"\d+(?=x)", r"(?i)select", r"x{2,60}",
                   r"\bword\b", r"^(?:\w+\.)+com$", r"(?m)^a$", r"(a)\1", r"[^\W\d]+"):
        for how in ("fullmatch", "match", "search"):
            more, fewer, letters = pattern(source, 0, how)
            for text in texts:
                real = bool(getattr(re, how)(source, text))
                inside = [z3.simplify(z3.InRe(z3.StringVal(text), language)) for language in (more, fewer)]
                assert not (real and z3.is_false(inside[0])), (how, source, text)
                assert not (not real and z3.is_true(inside[1])), (how, source, text)
                assert not real or set(text) <= letters, (how, source, text)


def test_random_programs_never_get_a_wrong_proof():
    results = [check(seed, count=120) for seed in range(60)]
    assert sum(proven for proven, _, _ in results) >= 5
    assert [(v, code) for _, v, code in results if v is not None] == []



def test_a_resolved_path_checked_against_its_parents():
    code = ("from pathlib import Path\nfrom flask import request\ndef view():\n    v = request.args['v']\n"
            "    base = Path('up').resolve()\n    if base not in %s:\n        raise ValueError\n    return open(base / v).read()\n")
    assert detect_issues(code % "(base / v).resolve().parents")["issues"] == []
    assert detect_issues(code % "(base / v).parents")["issues"][0]["type"] == "PathTraversal"  # ".." is still in there
