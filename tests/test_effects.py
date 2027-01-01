"""A fix must still do the job: the same command, query, file, address or page for harmless input."""

import pytest

from aiverify.analyzer.engine import detect_issues
from aiverify.verifier.effects import (DIFFERENT, GONE, LISTED, SAME, UNCLEAR, UNSEEN, _command, _query, compare,
                                       harmless)
from aiverify.verifier.exploit import _top_level_functions
from aiverify.verifier.patch_verifier import PARTIAL, REJECTED, VERIFIED, PatchVerifier

START = "import ast, ipaddress, os, re, shlex, socket, subprocess, sys\n"
SCRIPT = START + "v = input()\n{}\n"
QUERY = "import sqlite3\n\n\ndef find(v):\n    db = sqlite3.connect('shop.db')\n    {}\n\n\nprint(find(input()))\n"
PAGE = (START + "import requests\nfrom urllib.parse import urlparse\nfrom flask import Flask, abort, redirect, render_template_string, request, "
        "send_from_directory\nfrom markupsafe import escape\napp = Flask(__name__)\n\n\n@app.route('/x')\ndef view():\n    v = request.args['v']\n    {}\n")

PING = ("command_injection", SCRIPT, "os.system('ping -c 1 ' + v)")
PIPE = ("command_injection", SCRIPT, "subprocess.run('dig ' + v + ' | tail -1 2>/dev/null', shell=True)")
USERS = ("sql_injection", QUERY, "return db.execute(\"SELECT * FROM users WHERE name = '\" + v + \"'\").fetchall()")
ORDER = ("sql_injection", QUERY, "return db.execute('SELECT * FROM users ORDER BY ' + v).fetchall()")
FILE = ("path_traversal", PAGE, "return open('uploads/' + v).read()")
FETCH = ("ssrf", PAGE, "return requests.get(v).text")
GO = ("open_redirect", PAGE, "return redirect(v)")
HELLO = ("xss", PAGE, "return '<p>' + v + '</p>'")
TEMPLATE = ("template_injection", PAGE, "return render_template_string('<h1>Hi ' + v + '</h1>')")
CALC = ("code_injection", SCRIPT, "print(eval(v))")


def check(case, fix):
    category, program, sink = case
    pad = " " * 4 if program is not SCRIPT else ""
    original = program.replace("{}", sink)
    return compare(original, program.replace("{}", fix.replace("\n", "\n" + pad)), category, _top_level_functions(original))


@pytest.mark.parametrize("case, fix", [
    (PING, "subprocess.run(['ping', '-c', '1', '--', v])"),
    (PING, "os.system('ping -c 1 ' + shlex.quote(v))"),
    (PING, "subprocess.run(['/usr/bin/ping', '-c', '1', v], timeout=5)"),
    (PING, "if not re.fullmatch(r'[a-z0-9.]+', v):\n    sys.exit('bad host')\nsubprocess.run(['ping', '-c', '1', v])"),
    (PIPE, "dig = subprocess.Popen(['dig', v], stdout=subprocess.PIPE)\nsubprocess.run(['tail', '-1'], stdin=dig.stdout)"),
    (USERS, "return db.execute('SELECT * FROM users WHERE name = ?', (v,)).fetchall()"),
    (USERS, "return db.execute('select * from users where name=:name;', {'name': v}).fetchall()"),
    (FILE, "return open(os.path.join('uploads', os.path.basename(v))).read()"),
    (FILE, "p = os.path.realpath(os.path.join('uploads', v))\nif not os.path.isfile(p):\n    abort(404)\nreturn open(p).read()"),
    (FILE, "from werkzeug.utils import secure_filename\nreturn open(os.path.join('uploads', secure_filename(v))).read()"),
    (FILE, "return send_from_directory('uploads', v)"),
    (FETCH, "if not ipaddress.ip_address(socket.gethostbyname(urlparse(v).hostname)).is_global:\n    abort(400)\nreturn requests.get(v).text"),
    (GO, "if not v.startswith('/') or v.startswith('//'):\n    v = '/'\nreturn redirect(v)"),
    (HELLO, "return '<p>' + str(escape(v)) + '</p>'"),
    (HELLO, "return render_template_string('<p>{{ v }}</p>', v=v)"),
    (TEMPLATE, "return render_template_string('<h1>Hi {{ name|e }}</h1>', name=v)"),
])
def test_good_fix_does_the_same(case, fix):
    result = check(case, fix)
    assert result.status == SAME, result.message


@pytest.mark.parametrize("case, fix, status", [
    (PING, "subprocess.run(['echo', 'done'])", DIFFERENT),
    (PING, "subprocess.run(['echo', v])", DIFFERENT),
    (PING, "subprocess.run(['ping', '-c', '1', 'localhost'])", DIFFERENT),
    (PING, "raise SystemExit('not allowed')", GONE),
    (PING, "print('disabled')", GONE),
    (USERS, "return db.execute('SELECT * FROM users').fetchall()", DIFFERENT),
    (USERS, "return db.execute('SELECT * FROM products WHERE name = ?', (v,)).fetchall()", DIFFERENT),
    (USERS, "return []", GONE),
    (ORDER, "return db.execute('SELECT * FROM users ORDER BY id').fetchall()", DIFFERENT),
    (FILE, "return open('uploads/index.txt').read()", DIFFERENT),
    (FILE, "abort(403)", GONE),
    (FETCH, "return requests.get('https://example.com').text", DIFFERENT),
    (GO, "return redirect('/')", DIFFERENT),
    (HELLO, "return '<p>hidden</p>'", DIFFERENT),
    (TEMPLATE, "return ''", GONE),
    (CALC, "print(0)", DIFFERENT),
])
def test_fake_fix_is_noticed(case, fix, status):
    assert check(case, fix).status == status


@pytest.mark.parametrize("case, fix, status, words", [
    (PING, "if v not in {'a.example', 'b.example'}:\n    sys.exit(1)\nos.system('ping -c 1 ' + v)", LISTED, "'a.example', 'b.example'"),
    (ORDER, "column = v if v in ('price', 'title') else 'id'\nreturn db.execute('SELECT * FROM users ORDER BY ' + column).fetchall()", LISTED, "'price', 'title'"),
    (USERS, "return db.execute('SELECT id FROM users WHERE name = ?', (v,)).fetchall()", UNCLEAR, "select id from users"),
    (PING, "print(socket.gethostbyname(v))", UNCLEAR, "cannot be compared"),
    (PING, "import nonsense_module\nnonsense_module.ping(v)", UNCLEAR, "cannot be compared"),
])
def test_what_only_a_person_can_decide(case, fix, status, words):
    result = check(case, fix)
    assert result.status == status and words in result.message


def test_file_functions_that_do_what_a_command_did():
    case = ("command_injection", SCRIPT, "os.system('rm uploads/' + v)")
    assert check(case, "os.remove(os.path.join('uploads', v))").status == SAME
    assert check(case, "os.remove('uploads/old.txt')").status == GONE


def test_nothing_to_compare_is_not_a_verdict():
    assert compare("x = 1\n", "x = 2\n", "command_injection", []).status == UNSEEN


def test_the_same_command_and_the_same_query():
    assert _command("tar czf a.tgz 'my dir' > /dev/null 2>&1; ls | wc -l", True) == [("tar", "czf", "a.tgz", "my dir"), ("ls",), ("wc", "-l")]
    assert _command(["/bin/sh", "-c", "ping -- a"], False) == _command(["C:\\bin\\PING.EXE", "a"], False) == [("ping", "a")]
    assert _query("SELECT * FROM t WHERE a = 'x''y' AND n = 5;", None) == _query('select * from "t" where a = %s and n = %s', ["x'y", "5.0"])
    assert _query("... LIKE '%' || ? || '%'", ["a"]) == _query("... LIKE %(q)s", {"q": "%a%"})
    assert _query("SELECT ?", None) != _query("SELECT ?", ["a"])


def test_input_from_the_checks_of_the_patch():
    inputs, listed = harmless("command_injection", "v = 'red'\nif v in ('red',): pass\n", "import re\nif v in {'red', 'blue'} or re.fullmatch(r'\\d{3}-[ab]', v): pass\n")
    assert "blue" in listed and "red" in inputs and "red" not in listed  # the original already had it
    assert "111-a" in inputs and "111-a" not in listed


@pytest.mark.parametrize("fake", ["['echo', 'done']", "['ping', '-c', '1', 'localhost']"])
def test_fake_fix_is_rejected_by_the_verifier(fake):
    original = "import subprocess\n\n\ndef ping(host: str):\n    return subprocess.run('ping -c 1 ' + host, shell=True).returncode\n\n\nprint(ping(input()))\n"
    issues = detect_issues(original)["issues"]
    verify = lambda command: PatchVerifier().verify(original, original.replace("'ping -c 1 ' + host, shell=True", command), issues, check_exploit=True)  # noqa: E731
    report = verify(fake)
    assert report.status == REJECTED and [s.name for s in report.stages if s.status == "fail"] == ["effect"]
    assert "ping -c 1 aivx7ok" in report.feedback()
    assert verify("['ping', '-c', '1', host]").status == VERIFIED


SHELL = "'ping -c 1 ' + host, shell=True"
FLASK_JSON = ("import subprocess\nfrom flask import Flask, jsonify, request\napp = Flask(__name__)\n\n\n@app.post('/ping')\ndef ping():\n    data = request.get_json()\n"
              "    if not data or 'host' not in data:\n        return jsonify(error='host is missing'), 400\n    host = data['host']\n"
              f"    return jsonify(code=subprocess.run({SHELL}).returncode)\n")
DJANGO_JSON = ("import json\nimport subprocess\nfrom django.http import JsonResponse\n\n\ndef ping(request):\n    host = json.loads(request.body)['host']\n"
               f"    return JsonResponse({{'code': subprocess.run({SHELL}).returncode}})\n")
FASTAPI = f"import subprocess\nfrom fastapi import Depends, FastAPI, Query\napp = FastAPI()\n\n\n@app.get('/ping')\nasync def ping(host: str = Query(...)):\n    return subprocess.run({SHELL}).returncode\n"
FASTAPI_BODY = f"import subprocess\nfrom fastapi import FastAPI, Request\napp = FastAPI()\n\n\n@app.post('/ping')\nasync def ping(request: Request):\n    host = (await request.json())['host']\n    return subprocess.run({SHELL}).returncode\n"
AIOHTTP = f"import subprocess\nfrom aiohttp import web\n\n\nasync def ping(request):\n    host = request.query['host']\n    subprocess.run({SHELL})\n    return web.Response(text='ok')\n"


@pytest.mark.parametrize("program", [FLASK_JSON, DJANGO_JSON, FASTAPI, FASTAPI_BODY, AIOHTTP], ids=["flask json", "django json", "fastapi", "fastapi body", "aiohttp"])
def test_web_frameworks_are_really_tried_out(program):
    issues = [i for i in detect_issues(program)["issues"] if i["cwe"] == "CWE-78"]
    verify = lambda command: PatchVerifier().verify(program, program.replace(SHELL, command), issues, check_exploit=True)  # noqa: E731
    good, fake = verify("['ping', '-c', '1', host]"), verify("['echo', 'done']")
    assert good.status == VERIFIED, good.feedback()
    assert good.stage("exploit").status == good.stage("effect").status == "pass"
    assert fake.status == REJECTED


def test_nothing_is_verified_that_was_never_tried():
    # the sandbox has no idea how to call this handler, so only the re-scan speaks for the fix
    program = f"import subprocess\n\n\ndef on_message(message):\n    host = message.payload.fields[0].value\n    subprocess.run({SHELL})\n"
    issues = detect_issues(program)["issues"]
    report = PatchVerifier().verify(program, program.replace(SHELL, "['ping', '-c', '1', host]"), issues, check_exploit=True)
    assert report.stage("security").status == "pass" and report.status == PARTIAL
    assert "could not be tried out" in report.findings[0]["reason"]


SESSION = ("import base64\nimport pickle\nfrom flask import Flask, request\napp = Flask(__name__)\n\n\n@app.get('/restore')\ndef restore():\n"
           "    session = pickle.loads(base64.b64decode(request.cookies['session']))\n    return 'Welcome back, ' + str(session['name'])\n")


def test_another_data_format_is_worth_a_warning():
    result = compare(SESSION, SESSION.replace("pickle", "json"), "deserialization", ["restore"])
    assert result.status == UNCLEAR and "another format" in result.message
    fake = SESSION.replace("str(session['name'])", "'friend'").replace("pickle.loads", "").replace("import pickle\n", "")
    assert compare(SESSION, fake, "deserialization", ["restore"]).status == DIFFERENT


def test_safe_yaml_reads_the_same():
    pytest.importorskip("yaml")
    original = "import yaml\n\nsettings = yaml.load(input(), Loader=yaml.UnsafeLoader)\n"
    assert compare(original, original.replace("yaml.load(input(), Loader=yaml.UnsafeLoader)", "yaml.safe_load(input())"), "deserialization", []).status == SAME


LOGIN = ("from flask import Flask, abort, redirect, request\napp = Flask(__name__)\n\n\n@app.post('/login')\ndef login():\n    user = request.form.get('user')\n"
         "    if user != 'admin' or request.form['password'] != 'demo':\n        abort(401)\n    to = request.args.get('next', '/')\n    return redirect(to)\n")


def test_code_behind_a_login_is_tried_out():
    issues = detect_issues(LOGIN)["issues"]
    verify = lambda place: PatchVerifier().verify(LOGIN, LOGIN.replace("redirect(to)", f"redirect({place})"), issues, check_exploit=True)  # noqa: E731
    good = verify("to if to.startswith('/') and not to.startswith('//') and '\\\\' not in to and to.isprintable() else '/'")
    assert good.status == VERIFIED and good.stage("exploit").status == "pass", good.feedback()
    assert verify("'/'").status == REJECTED


def test_formula_has_to_keep_its_variables():
    original = "def apply(formula: str, x: float):\n    return eval(formula, {'x': x})\n"
    numbers = original.replace("eval(formula, {'x': x})", "ast.literal_eval(formula)")
    result = compare(original, "import ast\n" + numbers, "code_injection", ["apply"])
    assert result.status == UNCLEAR and "x + 41" in result.message


def test_a_folder_is_not_a_file():
    assert check(FILE, "if not v.endswith('/'):\n    abort(400)\nreturn open('uploads/' + v).read()").status == GONE


def test_own_tar_filter_is_no_protection():
    code = "import tarfile\n\nwith tarfile.open('a.tgz') as tar:\n    tar.extractall('out', filter={})\n"
    kinds = lambda f: {i["type"] for i in detect_issues(code.format(f))["issues"]}  # noqa: E731
    assert "TarSlip" in kinds("lambda m, p: m") and "TarSlip" not in kinds("'data'") | kinds("tarfile.data_filter")


def verdict(original, old, new):
    return PatchVerifier().verify(original, original.replace(old, new), detect_issues(original)["issues"], check_exploit=True)


def test_functions_get_arguments_of_the_right_kind():
    find = "def find(conn, name):\n    return conn.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\").fetchall()\n"
    assert verdict(find, "\"SELECT * FROM users WHERE name = '\" + name + \"'\"", "'SELECT * FROM users WHERE name = ?', (name,)").status == VERIFIED
    assert verdict(find, "\"SELECT * FROM users WHERE name = '\" + name + \"'\"", "'SELECT * FROM users'").status == REJECTED
    cities = "def users(conn, cities):\n    names = ', '.join(\"'\" + c + \"'\" for c in cities)\n    return conn.execute('SELECT * FROM users WHERE city IN (' + names + ')').fetchall()\n"
    bound = "def users(conn, cities):\n    marks = ', '.join('?' for c in cities)\n    return conn.execute('SELECT * FROM users WHERE city IN (' + marks + ')', list(cities)).fetchall()\n"
    assert PatchVerifier().verify(cities, bound, detect_issues(cities)["issues"], check_exploit=True).stage("effect").status == "pass"


def test_ordinary_input_has_to_work():
    strict = "if not v.isalnum():\n    abort(404)\nreturn open('uploads/' + v).read()"
    result = check(FILE, strict)
    assert result.status == UNCLEAR and "aivx7ok.txt" in result.message
    assert check(CALC, "print(ast.literal_eval(v))").status == UNCLEAR  # cannot calculate 1 + 2


def test_folder_of_a_command():
    case = ("command_injection", SCRIPT, "os.system('cd ' + v + ' && git log')")
    assert check(case, "subprocess.run(['git', 'log'], cwd=v)").status == SAME
    assert check(case, "subprocess.run(['git', 'log'])").status != SAME


def test_placeholder_has_to_fit_the_database():
    query = "\"SELECT * FROM users WHERE name = '\" + name + \"'\""
    given = f"def find(conn, name):\n    return conn.execute({query}).fetchall()\n"
    lite = f"import sqlite3\n\ndef find(name):\n    return sqlite3.connect('a.db').execute({query}).fetchall()\n"
    postgres = f"import psycopg2\n\ndef find(name):\n    cur = psycopg2.connect('').cursor()\n    cur.execute({query})\n    return cur.fetchall()\n"
    for program, right in ((given, "?"), (lite, "?"), (postgres, "%s")):
        for mark in ("?", "%s"):
            status = verdict(program, query, f"'SELECT * FROM users WHERE name = {mark}', (name,)").status
            assert (status == VERIFIED) == (mark == right), (program, mark, status)


def test_our_own_fix_uses_the_right_placeholder():
    from aiverify.repair.repair_loop import RepairAgent
    code = "def find(conn, name):\n    return conn.execute(\"SELECT * FROM users WHERE name = '%s'\" % name).fetchall()\n"
    result = RepairAgent(use_ai=False, check_exploit=True).run(code, detect_issues(code)["issues"])
    assert result.status == VERIFIED and "name = ?" in result.fixed_code
