"""Deterministic fix rules (aiverify/repair/rules.py): each rewrite removes the finding
and keeps the program's intent; patterns without a safe mechanical fix are declined."""

import ast

import pytest

from aiverify.analyzer.engine import detect_issues
from aiverify.repair.rules import apply_rule, argv_from, parameterize


def fix_all(code):
    for issue in detect_issues(code)["issues"]:
        code = apply_rule(code, issue) or code
    return code


def remaining(code):
    return [i["type"] for i in detect_issues(code)["issues"]]


# ---- command injection ------------------------------------------------------------

def test_shell_string_becomes_argument_list():
    fixed = fix_all('import os\nhost = input()\nos.system("ping -c 1 " + host)\n')
    assert "subprocess.call(['ping', '-c', '1', host])" in fixed
    assert remaining(fixed) == []


def test_fstring_shell_true_dropped():
    fixed = fix_all('import subprocess\np = input()\nsubprocess.Popen(f"grep {p} app.log", shell=True)\n')
    assert "subprocess.Popen(['grep', p, 'app.log'])" in fixed
    assert "shell" not in fixed


def test_popen_read_becomes_run_stdout():
    fixed = fix_all('import os\nh = input()\nout = os.popen("nslookup " + h).read()\n')
    assert "subprocess.run(['nslookup', h], capture_output=True, text=True).stdout" in fixed


def test_command_built_in_variable_is_rewritten_at_assignment():
    fixed = fix_all('import os\nh = input()\ncmd = "ping " + h\nos.system(cmd)\n')
    assert "cmd = ['ping', h]" in fixed and "subprocess.call(cmd)" in fixed


@pytest.mark.parametrize("expr", [
    '"echo " + x + " | wc"',      # shell syntax in the constant part: not safely splittable
    'x + " --help"',              # the program itself is user-controlled
])
def test_unsafe_to_split_commands_are_declined(expr):
    assert argv_from(ast.parse(expr, mode="eval").body) is None


def test_value_glued_to_a_word_stays_one_argument():
    argv = argv_from(ast.parse('"tar czf out" + x', mode="eval").body)
    assert ast.unparse(argv) == "['tar', 'czf', f'out{x}']"


def test_whole_command_from_user_is_not_rewritten():
    assert apply_rule("import os\nos.system(input())\n", {"type": "CommandInjection", "line": 2}) is None


# ---- SQL injection --------------------------------------------------------------------

@pytest.mark.parametrize("src, query, nparams", [
    ('f"SELECT * FROM u WHERE id = {uid}"', "SELECT * FROM u WHERE id = ?", 1),
    ('"SELECT * FROM u WHERE name = \'%s\'" % name', "SELECT * FROM u WHERE name = ?", 1),
    ('"SELECT * FROM p WHERE t LIKE \'%" + term + "%\'"', "SELECT * FROM p WHERE t LIKE ?", 1),
    ('"UPDATE u SET a = \'{}\' WHERE id = {}".format(a, i)', "UPDATE u SET a = ? WHERE id = ?", 2),
])
def test_parameterize(src, query, nparams):
    q, params = parameterize(ast.parse(src, mode="eval").body, "?")
    assert q == query and len(params) == nparams


def test_sql_fix_uses_driver_placeholder():
    sqlite = fix_all('import sqlite3\ncur = sqlite3.connect("a").cursor()\nn = input()\n'
                     'cur.execute("SELECT * FROM u WHERE n = \'" + n + "\'")\n')
    assert "cur.execute('SELECT * FROM u WHERE n = ?', (n,))" in sqlite
    pg = fix_all('import psycopg2\ncur = psycopg2.connect("").cursor()\nn = input()\n'
                 'cur.execute(f"SELECT * FROM u WHERE n = \'{n}\'")\n')
    assert "cur.execute('SELECT * FROM u WHERE n = %s', (n,))" in pg
    assert remaining(sqlite) == [] and remaining(pg) == []


def test_like_wildcards_move_into_the_parameter():
    fixed = fix_all('import sqlite3\ncur = sqlite3.connect("a").cursor()\nt = input()\n'
                    'cur.execute("SELECT * FROM p WHERE title LIKE \'%" + t + "%\'")\n')
    assert "(f'%{t}%',)" in fixed


# ---- other classes ----------------------------------------------------------------------

def test_deserialization_rules():
    assert "json.loads(blob)" in fix_all("import pickle\nblob = input()\nobj = pickle.loads(blob)\n")
    assert "yaml.safe_load(input())" in fix_all("import yaml\nd = yaml.load(input(), Loader=yaml.Loader)\n")


def test_path_is_confined_to_its_base_directory():
    fixed = fix_all('import os\nBASE = "/srv/files"\npath = os.path.join(BASE, input())\n'
                    'print(open(path).read())\n')
    assert "path = _safe_path(BASE, input())" in fixed and "def _safe_path" in fixed
    assert remaining(fixed) == []
    ns = {}
    exec(compile(fixed.split("BASE =")[0], "<fix>", "exec"), ns)  # just the helper + imports
    with pytest.raises(ValueError):
        ns["_safe_path"]("/srv/files", "../../etc/passwd")
    assert ns["_safe_path"]("/srv/files", "a/b.txt").replace("\\", "/").endswith("files/a/b.txt")


def test_tar_extraction_gets_data_filter():
    fixed = fix_all('import tarfile\nwith tarfile.open("x") as t:\n    t.extractall("out")\n')
    assert "extractall('out', filter='data')" in fixed


def test_web_rules():
    flask = "from flask import Flask, request, redirect, render_template_string\napp = Flask(__name__)\n"
    red = fix_all(flask + '@app.route("/l")\ndef l():\n    return redirect(request.args["next"])\n')
    assert "redirect(_safe_redirect(request.args['next']))" in red and remaining(red) == []
    tpl = fix_all(flask + '@app.route("/h")\ndef h():\n    return render_template_string("Hi " + request.args["n"])\n')
    assert "render_template_string('Hi {{ v0 }}', v0=request.args['n'])" in tpl
    xss = fix_all(flask + '@app.route("/s")\ndef s():\n    return f"<p>{request.args[\'q\']}</p>"\n')
    assert "html.escape(str(request.args['q']))" in xss and remaining(xss) == []


def test_secret_moves_to_environment():
    fixed = fix_all('API_KEY = "sk_live_' + "a" * 24 + '"\n')
    assert "API_KEY = os.environ.get('API_KEY', '')" in fixed


def test_safe_redirect_helper_behaviour():
    from aiverify.repair.rules import SAFE_REDIRECT
    ns = {}
    exec(SAFE_REDIRECT, ns)
    f = ns["_safe_redirect"]
    assert f("/account") == "/account"
    assert f("//evil.example") == "/" and f("https://evil.example") == "/" and f("/\\evil") == "/"


@pytest.mark.parametrize("before, after", [
    ('["tar", "czf", "b.tgz", x]', "['tar', 'czf', 'b.tgz', '--', x]"),
    ('["git", "clone", x, "dest"]', "['git', 'clone', '--', x, 'dest']"),
    ('["ssh", x, "uptime"]', "['ssh', '--', x, 'uptime']"),
])
def test_untrusted_values_are_kept_from_becoming_options(before, after):
    fixed = fix_all(f"import subprocess\nx = input()\nsubprocess.run({before})\n")
    assert after in fixed


@pytest.mark.parametrize("argv", [
    '["git", "checkout", x]',       # `--` would turn the branch into a file name
    '["tar", "czf", x]',            # x is the archive name
    '["curl", "-o", x]',            # x belongs to -o
])
def test_no_separator_where_it_would_change_the_command(argv):
    code = f"import subprocess\nx = input()\nsubprocess.run({argv})\n"
    assert "'--'" not in fix_all(code)


def test_shell_string_becomes_an_argument_list_with_separator():
    fixed = fix_all('import os\nx = input()\nos.system("tar czf b.tgz " + x)\n')
    assert "subprocess.call(['tar', 'czf', 'b.tgz', '--', x])" in fixed
