"""Fixes change only the lines they need: comments, blank lines and quotes elsewhere stay."""

import ast
import difflib

import pytest

from aiverify.analyzer.engine import detect_issues
from aiverify.repair.minimal import follow_line, minimal
from aiverify.repair.repair_loop import RepairAgent


def repair(code):
    return RepairAgent(use_ai=False, check_behaviour=False).run(code, detect_issues(code)["issues"]).fixed_code


def changed(before, after):
    return [d for d in difflib.ndiff(before.splitlines(), after.splitlines()) if d[0] in "+-"]


SQL = '''"""Users."""
import sqlite3
from flask import request   # the web part


def user():
    # look the user up
    name = request.args["name"]
    db = sqlite3.connect("x.db")   # fast enough

    return db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall()
'''


def test_only_the_query_changes():
    fixed = repair(SQL)
    assert len(changed(SQL, fixed)) == 2 and "# look the user up" in fixed and "# fast enough" in fixed


def test_several_findings_in_a_file_with_comments():
    code = SQL + '''

# a second one, after lines that move
def group():
    name = request.args["group"]
    # keep me
    return sqlite3.connect("x.db").execute(f"SELECT * FROM groups WHERE name = '{name}'").fetchall()
'''
    fixed = repair(code)
    assert fixed.count("name = ?") == 2 and "# keep me" in fixed
    assert not [i for i in detect_issues(fixed)["issues"] if i["type"].startswith("SQL")]


@pytest.mark.parametrize("old, new", [
    ("x = 1  # one\ny = f(a, b)\n", "x = 1\ny = g(a, b)\n"),
    ("def f():\n    # why\n    return 1\n", "import os\ndef f():\n    check()\n    return 2\n"),
    ("if a:\n    b()  # b\nelse:\n    c()\n", "if a:\n    b()\nelse:\n    d()\n"),
    ("if a:\n    b()  # b\n    e()\n", "if a or z:\n    b()\n    q()\n    e()\n"),
    ("é = 'ü'; x = f('é', a)\n", "é = 'ü'; x = f('é', b)\n"),
    ("a = 1; b = 2\n", "a = 1\nimport os\nb = 3\n"),
    ("x = f(a)", "x = f(a)\ny = 2"),
    ("@d  # deco\ndef f(): pass\n", "import os\n@d\ndef f(): pass\n"),
    ("x = (a +\n     b)  # sum\n", "x = (a +\n     c)\n"),
    ("x = -a ** 2\n", "x = (-a) ** 2\n"),
    ("def f():\n    return a\n", "def f():\n    s = 'one\\ntwo'\n    return '''x\ny'''\n"),
    ("try:\n    a()  # t\nexcept E:\n    b()\n", "try:\n    a()\nexcept E:\n    c()\n"),
    ("f(a, k=1)  # k\n", "f(a, k=2, z=3)\n"),
])
def test_result_is_exactly_the_fixed_program(old, new):
    assert ast.dump(ast.parse(minimal(old, new))) == ast.dump(ast.parse(new))


def test_windows_line_endings_are_kept():
    out = minimal("a = 1  # x\r\nb = 2\r\n", "a = 1\nimport os\nb = 3\n")
    assert out == "a = 1  # x\r\nimport os\r\nb = 3\r\n"


def test_follow_line():
    assert follow_line("a\nb\nc\n", "x\ny\na\nb\nc\n", 3) == 5
    assert follow_line("a\nb\nc\n", "a\ncheck\nB\nc\n", 2) == 3
