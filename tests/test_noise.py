"""False alarms found by scanning large open-source projects, and what must still be reported."""

import pytest

from aiverify.analyzer.engine import detect_issues


def found(code):
    return [(i["type"], i["severity"]) for i in detect_issues(code)["issues"]]


SUB = "import shlex, subprocess, sys\nu = input()\n"


@pytest.mark.parametrize("code", [
    "cmd = ['ls']\ncmd = u\nsubprocess.run(cmd)\n",
    "if u:\n    cmd = u\nelse:\n    cmd = ['ls']\nsubprocess.run(cmd)\n",
    "if u:\n    cmd = ['ls']\nelse:\n    cmd = u\nsubprocess.run(cmd)\n",
    "if u:\n    cmd = ['bash', '-c', u]\nelse:\n    cmd = ['ls']\nsubprocess.run(cmd)\n",
    "cmd = [u, '-l']\nsubprocess.run(cmd)\n",
    "cmd = ['bash', '-c', 'ls ' + u]\nsubprocess.run(cmd)\n",
    "cmd = ['ls', u]\nsubprocess.run(cmd, shell=True)\n",
    "subprocess.run(shlex.split(f'{u} show'))\n",
])
def test_attacker_controls_the_command(code):
    assert ("CommandInjection", "CRITICAL") in found(SUB + code)


@pytest.mark.parametrize("code, kind", [
    ("cmd = [sys.executable, '-m', 'pip'] + [u]\nsubprocess.run(cmd)\n", "OSCommand"),
    ("cmd = ['git', 'clone', u]\nsubprocess.run(cmd)\n", "ArgumentInjection"),
    ("subprocess.run(shlex.split(f'git show {u}'))\n", "ArgumentInjection"),
])
def test_attacker_controls_only_an_argument(code, kind):
    assert [k for k, _ in found(SUB + code)] == [kind]


def test_fixed_program_in_a_variable_is_like_one_in_the_call():
    assert found(SUB + "if u:\n    cmd = ['nslookup', '--', u]\nelse:\n    cmd = ['dig', '--', u]\nsubprocess.run(cmd)\n") == []


WEB = "from flask import Flask, redirect, request, url_for\napp = Flask(__name__)\n@app.route('/<n>')\ndef f(n):\n"


def test_redirects():
    assert found(WEB + "    return redirect(url_for('home', org=n))\n") == []
    assert found(WEB + "    if is_safe_next_url(n):\n        return redirect(n)\n    return ''\n") == []
    assert found(WEB + "    return redirect(n)\n") == [("OpenRedirect", "CRITICAL")]
    assert ("OpenRedirect", "CRITICAL") in found(WEB + "    if is_logged_in(n):\n        return redirect(n)\n    return ''\n")


def test_files_named_by_the_person_running_the_program():
    assert found("import sys\nopen(sys.argv[1])\n") == [("PathTraversal", "MEDIUM")]
    assert found(WEB + "    return open(n).read()\n") == [("PathTraversal", "CRITICAL")]


def test_functions_exposed_by_frappe():
    code = "import frappe\n@frappe.whitelist()\ndef f(name):\n    frappe.db.sql(f\"select * from t where a = '{name}'\")\n"
    assert found(code) == [("SQLInjection", "CRITICAL")]


def test_other_execute_methods():
    assert found("def view(request, path):\n    action.execute(path)\n") == []


@pytest.mark.parametrize("stop, safe", [("abort(400)", True), ("raise ValueError(n)", True), ("print(n)", False)])
def test_checks_that_stop_by_calling_a_function(stop, safe):
    code = WEB + f"    if n not in ALLOWED:\n        {stop}\n    return open(n).read()\n"
    assert (("PathTraversal", "CRITICAL") not in found(code)) is safe
