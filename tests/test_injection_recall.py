"""Command and SQL injection patterns found missing on real CVEs (benchmark/results/REALWORLD.md)."""

import pytest

from aiverify.analyzer.engine import detect_issues


def found(code):
    return [(i["type"], i["severity"], i["line"]) for i in detect_issues(code)["issues"]]


# ---- command injection -----------------------------------------------------------

def test_shell_dash_c_in_argv_list_is_a_shell_command():
    code = ('from subprocess import Popen\n'
            'def install(deps):\n'
            '    Popen(["bash", "-c", f"pip install {deps}"]).wait()\n')
    assert ("OSCommand", "HIGH", 3) in found(code)
    tainted = 'import subprocess\nx = input()\nsubprocess.run(["sh", "-c", "echo " + x])\n'
    assert ("CommandInjection", "CRITICAL", 3) in found(tainted)


def test_variable_command_line_of_unknown_origin_is_medium_risk():
    code = 'import subprocess\ndef f(cmd):\n    return subprocess.check_output(cmd)\n'
    assert found(code) == [("OSCommand", "MEDIUM", 3)]


@pytest.mark.parametrize("code", [
    'import subprocess\nsubprocess.run(["bash", "-c", "make all"])\n',
    'import subprocess\ncmd = ["git", "status"]\nsubprocess.run(cmd)\n',
    'import subprocess\ndef f(path):\n    subprocess.run(["ls", "-l", path])\n',
])
def test_constant_or_fixed_program_commands_not_flagged(code):
    assert found(code) == []


# ---- SQL injection ------------------------------------------------------------------

def test_sql_built_with_interpolation_and_passed_to_wrapper():
    code = ('class DB:\n'
            '    def upd(self, ref, s):\n'
            '        req = f"UPDATE PilotAgents SET {s} WHERE PilotJobReference=\'{ref}\'"\n'
            '        return self._update(req)\n')
    assert found(code) == [("SQLInjectionRisk", "MEDIUM", 3)]


def test_tainted_sql_to_unknown_wrapper_is_critical():
    code = ('from flask import request\n'
            'def v(db):\n'
            '    q = "SELECT * FROM t WHERE id=%s" % request.args["id"]\n'
            '    return db.query(q)\n')
    assert ("SQLInjection", "CRITICAL", 3) in found(code)


def test_sql_reported_once_at_known_sink():
    code = ('def q(cur, name):\n'
            '    sql = "SELECT * FROM users WHERE name = \'" + name + "\'"\n'
            '    cur.execute(sql)\n')
    assert found(code) == [("SQLInjectionRisk", "HIGH", 3)]


def test_augmented_sql_building():
    code = ('def f(name):\n    sql = "SELECT * FROM users"\n'
            '    sql += " WHERE name = \'" + name + "\'"\n    return run(sql)\n')
    assert found(code) == [("SQLInjectionRisk", "MEDIUM", 3)]


def test_pandas_read_sql_is_a_sink():
    code = 'import pandas as pd\ndef f(con, t):\n    return pd.read_sql_query(f"SELECT * FROM {t}", con)\n'
    assert found(code) == [("SQLInjectionRisk", "HIGH", 3)]


@pytest.mark.parametrize("code", [
    'def q(cur, name):\n    cur.execute("SELECT * FROM users WHERE name = %s", (name,))\n',
    'TABLE = "users"\nsql = f"SELECT * FROM {TABLE}"\n',
    'def q(cur, ids):\n    cur.execute("SELECT * FROM t WHERE id IN (%s)" % ",".join(["%s"] * len(ids)), ids)\n',
    'def f(n, src):\n    print(f"Selected {n} items from {src}")\n',
    'def f(k):\n    raise ValueError("Invalid value for where clause: " + k)\n',
])
def test_parameterised_or_non_sql_strings_not_flagged(code):
    assert found(code) == []
