"""Shapes of code that the fix rules met in real applications."""

from aiverify.analyzer.engine import detect_issues
from aiverify.repair.patch import rule_patch


def fixed(code, kind):
    issue = next(i for i in detect_issues(code)["issues"] if i["type"] == kind)
    return rule_patch(code, [issue]).code


def test_every_branch_of_a_command_is_fixed():
    code = ("import subprocess\nhost = input()\nif win:\n    cmd = f'nslookup {host}'\nelse:\n    cmd = f'dig {host}'\n"
            "subprocess.run(cmd, shell=True)\n")
    out = fixed(code, "CommandInjection")
    assert "['nslookup'" in out and "['dig'" in out and "shell" not in out


def test_command_is_left_alone_when_one_branch_cannot_be_fixed():
    code = ("import subprocess\nhost = input()\nif win:\n    cmd = build(host)\nelse:\n    cmd = f'dig {host}'\n"
            "subprocess.run(cmd, shell=True)\n")
    assert fixed(code, "CommandInjection") == code


SQL = "import sqlite3\ncur = sqlite3.connect('x').cursor()\n"


def test_same_variable_name_in_another_function():
    code = SQL + ("def a():\n    n = input()\n    q = f\"SELECT * FROM t WHERE n = '{n}'\"\n    cur.execute(q)\n"
                  "def b():\n    q = 'SELECT 1'\n    cur.execute(q)\n    print(q)\n")
    out = fixed(code, "SQLInjection")
    assert "n = ?" in out and "cur.execute(q, (n,))" in out and "print(q)" in out


def test_query_that_is_also_shown():
    code = SQL + "n = input()\nq = f\"SELECT * FROM t WHERE n = '{n}'\"\ncur.execute(q)\nprint(q)\n"
    out = fixed(code, "SQLInjection")
    assert "cur.execute('SELECT * FROM t WHERE n = ?', (n,))" in out and out.endswith("print(q)\n")


def test_query_is_not_rebuilt_from_a_value_that_changed():
    code = SQL + "n = input()\nq = f\"SELECT * FROM t WHERE n = '{n}'\"\nn = 'x'\ncur.execute(q)\nprint(q)\n"
    assert fixed(code, "SQLInjection") == code


def test_named_format_and_percent_signs():
    code = ("import psycopg2\ncur = psycopg2.connect('').cursor()\nn = input()\n"
            "cur.execute(\"SELECT * FROM t WHERE a LIKE 'x%%' AND n = '%(n)s'\" % {'n': n})\n")
    assert "cur.execute(\"SELECT * FROM t WHERE a LIKE 'x%%' AND n = %s\", (n,))" in fixed(code, "SQLInjection")


def test_eval_with_variables_is_left_alone():
    # literal_eval() takes one argument and knows no variables; found on code written by a language model
    code = "def f(formula, x):\n    return eval(formula, {'__builtins__': {}}, {'x': x})\n"
    from aiverify.analyzer.engine import detect_issues
    assert rule_patch(code, detect_issues(code)["issues"]).code == code
    plain = "def f(text):\n    return eval(text, {'__builtins__': {}}, {})\n"
    assert "ast.literal_eval(text)" in rule_patch(plain, detect_issues(plain)["issues"]).code


def test_a_file_can_still_read_what_it_writes():
    import json
    from aiverify.analyzer.engine import detect_issues
    code = "import pickle\n\ndef save(data):\n    return pickle.dumps(data)\n\ndef load(raw):\n    return pickle.loads(raw)\n"
    fixed = rule_patch(code, detect_issues(code)["issues"]).code
    space = {}
    exec(fixed, space)
    assert space["load"](space["save"]({"a": [1, 2]})) == {"a": [1, 2]} and json.loads(space["save"](3)) == 3
    to_file = "import pickle\n\ndef save(data, f):\n    pickle.dump(data, f)\n\ndef load(raw):\n    return pickle.loads(raw)\n"
    assert rule_patch(to_file, detect_issues(to_file)["issues"]).code == to_file
