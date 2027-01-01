"""The parts of the "try it" page that can be tested without a browser (see tests/browser for the rest)."""

import json
import os
import subprocess
import sys

import pytest

from aiverify import browser
from aiverify.verifier import sandbox

CODE = "import os\nname = input()\nos.system('ping -c 1 ' + name)\n"


def test_scan_prove_and_fix():
    found = json.loads(browser.scan(CODE))["findings"]
    assert [(f["type"], f["line"], f["severity"], f["provable"]) for f in found] == [("CommandInjection", 3, "critical", True)]
    assert found[0]["path"][0] == "input()"
    assert json.loads(browser.prove(CODE, 0))["status"] == "CONFIRMED"
    fixed = json.loads(browser.fix(CODE, 0))
    assert fixed["status"] == "VERIFIED" and "subprocess" in fixed["code"]
    assert [c["name"] for c in fixed["checks"]] == ["syntax", "program", "security", "effect", "exploit"]


def test_code_that_does_not_parse():
    assert "error" in json.loads(browser.scan("def ("))


def test_replay_inside_the_page_leaves_no_trace():
    # In a process of its own: the replay replaces functions of the interpreter it runs in.
    program = """
import builtins, json, os, sys
from aiverify import browser
from aiverify.verifier import sandbox
code = %r
expected = browser.prove(code, 0)
sandbox.mode = lambda: "page"
before = os.system, open, builtins.input, sys.stdin, dict(sys.modules), list(sys.path)
for _ in range(2):  # a second replay must not see what the first one replaced
    assert browser.prove(code, 0) == expected
assert (os.system, open, builtins.input, sys.stdin, dict(sys.modules), list(sys.path)) == before
assert "CONFIRMED" in expected
print("same")
""" % CODE
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = subprocess.run([sys.executable, "-c", program], capture_output=True, text=True, cwd=root, timeout=120)
    assert out.stdout.strip() == "same", out.stderr[-2000:]


def test_page_mode_cannot_be_chosen_outside_a_browser(monkeypatch):
    with pytest.raises(ValueError):
        sandbox.set_mode("page")
    monkeypatch.setenv("AIVERIFY_SANDBOX", "page")
    with pytest.raises(sandbox.SandboxError):
        sandbox.mode()
