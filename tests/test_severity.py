"""How serious a finding is: "critical" is kept for input that an outsider is seen to control."""

import pytest

from aiverify.analyzer.engine import detect_issues

ROUTE = "import os\nimport requests\nfrom flask import Flask, redirect, request\n\napp = Flask(__name__)\nSETTINGS = {}\n\n\n@app.route('/')\ndef page():\n    key = request.args['key']\n"
DB = "import sqlalchemy as sa\nfrom sqlalchemy import select\n\n\n"


def found(code):
    return [(i["type"], i["severity"]) for i in detect_issues(code)["issues"] if i["type"] != "BroadException"]


@pytest.mark.parametrize("body, expected", [
    ("    os.system(key)\n", [("CommandInjection", "CRITICAL")]),
    ("    os.system(key.strip().decode())\n", [("CommandInjection", "CRITICAL")]),
    ("    os.system(clean_up(key))\n", [("CommandInjection", "CRITICAL")]),
    # the visitor picks a stored record, and does not write what is in it
    ("    os.system(repo.get_job(key).command)\n", [("OSCommand", "HIGH")]),
    ("    os.system(SETTINGS.get(key))\n", [("OSCommand", "HIGH")]),
    ("    os.system(SETTINGS.get('job', key))\n", [("CommandInjection", "CRITICAL")]),  # ... except the default
    ("    return redirect(auth.get_next_url(key))\n", []),
    # an answer from an address the visitor chose is the visitor's text
    ("    os.system(requests.get(key).text)\n", [("CommandInjection", "CRITICAL"), ("SSRF", "CRITICAL")]),
])
def test_looking_something_up_is_not_controlling_it(body, expected):
    assert found(ROUTE + body) == expected


@pytest.mark.parametrize("code, severity", [
    ("import os, sys\nos.system('ls ' + sys.argv[1])\n", "HIGH"),  # they can run commands already
    ("import sys\nexec(sys.stdin.read())\n", "HIGH"),
    ("import os\nos.system('ls ' + input())\n", "CRITICAL"),
])
def test_command_line_arguments_are_not_critical(code, severity):
    assert [s for _, s in found(code)] == [severity]


@pytest.mark.parametrize("code", [
    DB + "def f(conn, t, x):\n    return conn.execute(sa.select(t).where(t.c.id == x))\n",
    DB + "def f(conn, t, x):\n    q = select(t)\n    q = q.where(t.c.id == x).limit(5)\n    return conn.execute(q)\n",
    DB + "def f(conn, t, row):\n    conn.execute(t.insert().values(**row))\n",
])
def test_query_objects_are_not_sql_text(code):
    assert found(code) == []


@pytest.mark.parametrize("code, expected", [
    (DB + "def f(conn, t, x):\n    q = sa.select(t)\n    q = 'SELECT * FROM t WHERE id = ' + x\n    conn.execute(q)\n", ("SQLInjectionRisk", "HIGH")),
    (DB + "def f(conn, names, x):\n    conn.execute('SELECT ' + ', '.join(names) + ' FROM ' + x)\n", ("SQLInjectionRisk", "HIGH")),
    ("def run(cursor, query):\n    cursor.execute(query)\n", ("SQLInjectionRisk", "MEDIUM")),  # whoever calls it writes the SQL
    ("import os\n\n\ndef f(base, name):\n    return open(os.path.join(base, name))\n", ("PathTraversalRisk", "HIGH")),
    ("def f(path):\n    return open(path)\n", ("PathTraversalRisk", "MEDIUM")),
])
def test_text_put_together_here_weighs_more(code, expected):
    assert found(code) == [expected]


def test_a_function_of_a_module_is_not_a_database():
    assert found("import reporting\n\n\ndef f(name):\n    return reporting.execute(name)\n") == []


@pytest.mark.parametrize("line", [
    "AUTH_TYPE = 'eauth'", "AUTH_TOKEN_HEADER = 'X-Auth-Token'", "password_sql = 'PASSWORD(%(password)s)'", "SECRET_PLACEHOLDER = '--------'",
    "token = 'urn:ietf:params:oauth:token-type:access_token'", "d = {'token_type': 'Bearer'}", "d = {'passwd': '<hidden>'}",
    "SESSION_SECRET_ALGORITHM = 'HS256'",
])
def test_text_about_a_secret_is_not_a_secret(line):
    assert found(line + "\n") == []


@pytest.mark.parametrize("line", ["API_TOKEN = 'q8Zr2Lk9Vb4Xn7Tp'", "DB_PASSWORD = 'P@ssw0rd123'", "d = {'passwd': 'salt'}"])
def test_secrets_are_still_reported(line):
    assert found(line + "\n") == [("HardcodedSecret", "HIGH")]
