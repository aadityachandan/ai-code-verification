"""Taint through objects: attributes, methods, inheritance, constructors and other modules."""

import pytest

from aiverify.analyzer.engine import detect_issues, detect_project


def found(code):
    return [(i["type"], i["line"]) for i in detect_issues(code)["issues"]]


def kinds(code):
    return [t for t, _ in found(code)]


JOB = """import os
from flask import request
class Job:
    def __init__(self, target):
        self.target = target
    def run(self):
        os.system("ping " + self.target)
def view():
    Job({arg}).run()
"""


def test_constructor_argument_reaches_a_sink_in_another_method():
    assert found(JOB.format(arg='request.args["t"]')) == [("CommandInjection", 7)]
    issue = detect_issues(JOB.format(arg='request.args["t"]'))["issues"][0]
    assert any("request" in s for s in issue["sources"])


def test_without_an_attacker_it_is_only_unverified():
    assert found(JOB.format(arg='"localhost"')) == [("OSCommand", 7)]


def test_attribute_set_after_the_method_that_reads_it():
    code = ("import os\nclass A:\n    def go(self):\n        os.system(self.cmd)\n"
            "    def load(self):\n        self.cmd = input()\n")
    assert found(code) == [("CommandInjection", 4)]


def test_method_argument_and_return_value():
    code = ("import os\nclass A:\n    def build(self, h):\n        return 'ping ' + h\n"
            "    def go(self):\n        os.system(self.build(input()))\n")
    assert found(code) == [("CommandInjection", 6)]


def test_inherited_method_and_super():
    code = ("import os\nclass Base:\n    def __init__(self, c):\n        self.c = c\n"
            "    def go(self):\n        os.system(self.c)\n"
            "class Child(Base):\n    def __init__(self, c):\n        super().__init__(c)\n"
            "Child(input()).go()\n")
    assert found(code) == [("CommandInjection", 6)]


def test_overwritten_attribute_is_clean_again():
    code = "import subprocess\nclass A:\n    def go(self):\n        self.c = 'ls'\n        subprocess.run(self.c, shell=True)\n"
    assert found(code) == []


def test_class_in_another_module():
    files = {
        "app/__init__.py": "",
        "app/runner.py": ("import subprocess\nclass Runner:\n    def __init__(self, cmd):\n        self.cmd = cmd\n"
                          "    def run(self):\n        subprocess.run(self.cmd, shell=True)\n"),
        "app/views.py": ("from flask import request\nfrom app.runner import Runner\n"
                         "def view():\n    Runner(request.args['c']).run()\n"),
    }
    result = detect_project(files, ".")
    issue = next(i for i in result["app/runner.py"]["issues"] if i["line"] == 6)
    assert issue["type"] == "CommandInjection"
    assert any("views" in s for s in issue["sources"])


def test_function_re_exported_by_a_package():
    files = {
        "pkg/__init__.py": "from pkg.impl import go\n",
        "pkg/impl.py": "import os\ndef go(c):\n    os.system(c)\n",
        "main.py": "import sys\nfrom pkg import go\ngo(sys.argv[1])\n",
    }
    assert detect_project(files, ".")["pkg/impl.py"]["issues"][0]["type"] == "CommandInjection"


def test_recursive_classes_terminate():
    code = ("class A(B):\n    def f(self, x):\n        self.n = A()\n        return self.n.f(x)\n"
            "class B(A):\n    pass\nA().f(input())\n")
    assert found(code) == []


def test_list_append_carries_taint():
    code = "import subprocess, sys\ncmd = []\ncmd.append(sys.argv[1])\nsubprocess.run(cmd)\n"
    assert found(code) == [("CommandInjection", 4)]


def test_framework_validated_route_parameter_is_clean():
    code = ("from flask import Flask\napp = Flask(__name__)\n@app.route('/<int:n>/<name>')\n"
            "def x(n, name):\n    open(f'd/{n}')\n    open('d/' + name)\n")
    assert found(code) == [("PathTraversal", 6)]


@pytest.mark.parametrize("call, reported", [
    ('subprocess.run(["git", "clone", url])', True),
    ('subprocess.run(["/usr/bin/git", "clone", url])', True),
    ('subprocess.run(["git", "clone", "--", url])', False),
    ('subprocess.run(["git", "log", "--author=" + url])', False),
    ('subprocess.run(["git", "status"])', False),
    ('subprocess.run(["echo", url])', False),
])
def test_argument_injection(call, reported):
    code = f"import subprocess\nurl = input()\n{call}\n"
    assert ("ArgumentInjection" in kinds(code)) is reported


@pytest.mark.parametrize("code, kind", [
    ("import asyncio\nasync def f(c):\n    await asyncio.create_subprocess_shell(c)\n", "OSCommand"),
    ("import os\nos.execvp(input(), ['x'])\n", "CommandInjection"),
    ("import numpy as np\ndef f(p):\n    return np.load(p, allow_pickle=True)\n", "UnsafeDeserializationRisk"),
    ("from sympy import sympify\nsympify(input())\n", "EvalTainted"),
    ("import torch\ndef f(p):\n    return torch.load(p)\n", "UnsafeDeserializationRisk"),
])
def test_new_sinks(code, kind):
    assert kind in kinds(code)


@pytest.mark.parametrize("code", [
    "import numpy as np\ndef f(p):\n    return np.load(p)\n",
    "import torch\ndef f(p):\n    return torch.load(p, weights_only=True)\n",
    "import subprocess\nT = {'a': 'ls', 'b': 'df'}\nsubprocess.run(T.get(input(), 'ls'), shell=True)\n",
    "import subprocess\nc = input()\nassert c in ('ls', 'df')\nsubprocess.run(c, shell=True)\n",
    "import subprocess\nc = input()\nsubprocess.run(c if c in ('ls', 'df') else 'ls', shell=True)\n",
])
def test_safe_variants_are_not_reported(code):
    assert found(code) == []
