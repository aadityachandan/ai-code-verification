"""Unit tests for the flow-sensitive taint engine (detectors/security_detector.py)."""
import textwrap

import pytest

from aiverify.analyzer.engine import detect_issues


def types(code):
    return {i["type"] for i in detect_issues(textwrap.dedent(code))["issues"]}


# ----------------------------------------------------------------- sources --

@pytest.mark.parametrize("src", [
    "input()",
    "sys.argv[1]",
    "sys.stdin.read()",
    "request.args.get('x')",
    "request.form['x']",
    "request.data",
    "sock.recv(1024)",
])
def test_sources_reach_eval(src):
    assert "EvalTainted" in types(f"import sys\nv = {src}\neval(v)\n")


# ------------------------------------------------------------------- sinks --

@pytest.mark.parametrize("sink", [
    "os.system(x)",
    "os.popen(x)",
    "subprocess.run(x, shell=True)",
    "subprocess.check_output('ls ' + x, shell=True)",
    "subprocess.run([x, '-v'])",  # attacker picks the executable
])
def test_command_sinks(sink):
    assert "CommandInjection" in types(f"import os, subprocess\nx = input()\n{sink}\n")


def test_subprocess_list_with_tainted_argument_is_not_injection():
    assert not types("import subprocess\nx = input()\nsubprocess.run(['ping', x])\n")


@pytest.mark.parametrize("query", [
    "'SELECT * FROM t WHERE a = ' + x",
    "f'SELECT * FROM t WHERE a = {x}'",
    "'SELECT * FROM t WHERE a = %s' % x",
    "'SELECT * FROM t WHERE a = {}'.format(x)",
])
def test_sql_sinks(query):
    assert "SQLInjection" in types(f"x = input()\ncur.execute({query})\n")


def test_parameterised_and_constant_sql_are_clean():
    assert not types("x = input()\ncur.execute('SELECT * FROM t WHERE a = ?', (x,))\n"
                     "cur.execute('SELECT * FROM ' + 'users')\n")


@pytest.mark.parametrize("sink", [
    "pickle.loads(x)", "pickle.load(x)", "marshal.loads(x)", "jsonpickle.decode(x)",
    "yaml.load(x)", "yaml.load(x, Loader=yaml.Loader)", "yaml.unsafe_load(x)",
])
def test_deserialization_sinks(sink):
    assert "UnsafeDeserialization" in types(f"x = input()\n{sink}\n")


def test_yaml_safe_loader_is_clean():
    assert not types("import yaml\nx = input()\nyaml.load(x, Loader=yaml.SafeLoader)\n"
                     "yaml.safe_load(x)\n")


def test_path_sinks_and_constant_paths():
    assert "PathTraversal" in types("open('/data/' + input())\n")
    assert "PathTraversal" in types("from pathlib import Path\n(Path('/d') / input()).read_text()\n")
    assert not types("open('config.json')\nopen(__file__)\n")


# ------------------------------------------------------ sanitizers / guards --

@pytest.mark.parametrize("code", [
    "n = int(input())\nos.system('seq ' + str(n))\n",
    "import shlex\nsubprocess.run('ls ' + shlex.quote(input()), shell=True)\n",
    "import os\nopen(os.path.join('/d', os.path.basename(input())))\n",
])
def test_sanitizers(code):
    found = types(code)
    assert not ({"CommandInjection", "PathTraversal"} & found), found


def test_allowlist_guard_with_raise_cleans_after_if():
    code = """
    t = input()
    if t not in {"users", "orders"}:
        raise ValueError(t)
    cur.execute("SELECT * FROM " + t)
    """
    assert not types(code)


def test_allowlist_guard_cleans_inside_if_only():
    code = """
    t = input()
    if t in {"users", "orders"}:
        cur.execute("SELECT * FROM " + t)
    cur.execute("DELETE FROM " + t)
    """
    issues = detect_issues(textwrap.dedent(code))["issues"]
    assert [i["line"] for i in issues if i["type"] == "SQLInjection"] == [5]


def test_startswith_guard():
    code = """
    import os
    p = os.path.realpath(input())
    if not p.startswith("/srv/"):
        raise PermissionError(p)
    open(p)
    """
    assert "PathTraversal" not in types(code)


def test_branch_join_keeps_taint():
    code = """
    import os
    if flag:
        x = input()
    else:
        x = "ls"
    os.system(x)
    """
    assert "CommandInjection" in types(code)


def test_reassignment_with_constant_clears_taint():
    assert "CommandInjection" not in types("import os\nx = input()\nx = 'ls'\nos.system(x)\n")


# ---------------------------------------------------------- interprocedural --

def test_taint_through_parameter_and_return():
    code = """
    import os
    def wrap(v):
        return "echo " + v
    def run(c):
        os.system(c)
    run(wrap(input()))
    """
    found = types(code)
    assert "CommandInjection" in found and "OSCommand" not in found  # risk is shadowed


def test_taint_through_keyword_argument():
    code = """
    import os
    def backup(target="/tmp"):
        os.system("tar czf b.tgz " + target)
    backup(target=input())
    """
    assert "CommandInjection" in types(code)


def test_uncalled_function_param_is_only_a_risk():
    found = types("import os\ndef run(c):\n    os.system(c)\n")
    assert found == {"OSCommand"}


def test_recursion_terminates():
    code = "def f(x):\n    return f(x)\n\neval(f(input()))\n"
    assert "EvalTainted" in types(code)


def test_loop_carried_taint():
    code = """
    import os
    cmd = "ls"
    for part in [1, 2]:
        os.system(cmd)
        cmd = input()
    """
    assert "CommandInjection" in types(code)


# ------------------------------------------------------------------ secrets --

@pytest.mark.parametrize("code", [
    'password = "hunter22"\n',
    'db.connect(password="P@ssw0rd1")\n',
    'cfg = {"api_key": "a1b2c3d4e5"}\n',
    'AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG"\n',
    'x = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"\n',
    'h = {"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.abc"}\n',
])
def test_secrets_detected(code):
    assert "HardcodedSecret" in types(code)


@pytest.mark.parametrize("code", [
    'PASSWORD_FIELD = "password"\n',
    'msg = "Please enter your password"\n',
    'password = os.getenv("PW")\n',
    'author = "jsmith"\n',
    'compass = "north"\n',
    'tokenizer = "bert-base"\n',
])
def test_secret_false_positives_avoided(code):
    assert "HardcodedSecret" not in types(code)


def test_mongo_uri():
    assert "MongoURI" in types('URI = "mongodb+srv://admin:pw123@c0.mongodb.net/db"\n')


# ----------------------------------------------------------------- metadata --

def test_every_issue_has_cwe():
    code = "import os, pickle\nx = input()\neval(x)\nos.system(x)\npickle.loads(x)\n"
    issues = detect_issues(code)["issues"]
    assert issues and all(i["cwe"] and i["cwe"].startswith("CWE-") for i in issues)


def test_flow_edges_describe_source_to_sink():
    edges = detect_issues("a = input()\nb = a\neval(b)\n")["flow_edges"]
    pairs = {(e["from"], e["to"]) for e in edges}
    assert ("input()", "a") in pairs and ("a", "b") in pairs
    assert any(e["type"] == "sink" and e["from"] == "b" for e in edges)
