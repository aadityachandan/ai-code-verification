"""Learned library rules: qualified names, what a model may and may not decide, and their effect."""

import ast
import json

import pytest

from aiverify import learn
from aiverify.analyzer.engine import detect_issues
from aiverify.detectors import library_rules as lr


@pytest.fixture
def rules():
    yield lr.set_rules
    lr.set_rules(None)


def calls(code):
    return set(lr.library_calls(ast.parse(code)).values())


def kinds(code):
    return [(i["type"], i["severity"]) for i in detect_issues(code)["issues"]]


def test_qualified_names_follow_objects():
    assert "fabric.Connection().run" in calls("import fabric\nc = fabric.Connection('h')\nc.run('x')\n")
    assert "db.connect().cursor().go" in calls("from db import connect as c\nwith c() as k:\n    q = k.cursor()\n    q.go(1)\n")
    assert "a.B().run" in calls("from a import B\nclass T:\n def __init__(self):\n  self.b = None\n  self.b = B()\n"
                                " def f(self):\n  self.b.run()\n")


def test_ambiguous_or_own_objects_have_no_name():
    code = "from a import B, C\nx = B() \nif z:\n    x = C()\nx.run()\nmine().run()\n"
    assert not any(q.endswith(".run") for q in calls(code))
    assert calls("from . import helper\nhelper.run()\n") == set()


SINK = {"fabric.Connection().run": {"kind": "sink", "category": "command_injection", "arg": 0, "name": "command"}}
RUN = "import fabric\nc = fabric.Connection('h')\n"


def test_sink_rule(rules):
    assert kinds(RUN + "c.run(input())\n") == []
    rules(SINK)
    assert kinds(RUN + "c.run(input())\n") == [("CommandInjection", "CRITICAL")]
    assert kinds(RUN + "c.run(command=input())\n") == [("CommandInjection", "CRITICAL")]
    assert kinds(RUN + "c.run('ls')\n") == []
    assert kinds(RUN + "def f(x):\n    c.run(x)\n") == [("OSCommand", "MEDIUM")]


def test_learned_ssrf_rule_needs_control_of_the_host(rules):
    rules({"web.fetch": {"kind": "sink", "category": "ssrf", "arg": 0, "name": "url"}})
    assert kinds("import web\nweb.fetch(f'https://a.com/{input()}')\n") == []
    assert kinds("import web\nweb.fetch(url=input())\n") == [("SSRF", "MEDIUM")]


def test_source_rule(rules):
    code = "import bus, os\nm = bus.connect().receive()\nos.system(m)\n"
    rules({"bus.connect().receive": {"kind": "source"}})
    found = detect_issues(code)["issues"]
    assert [i["type"] for i in found] == ["CommandInjection"]
    assert found[0]["sources"] == ["bus.connect().receive()"]


def test_rules_cannot_hide_findings(rules):
    code = "import lib, os\nos.system(lib.clean(input()))\n"
    before = kinds(code)
    rules({"lib.clean": {"kind": "sanitizer"}, "os.system": {"kind": "none"}})
    assert kinds(code) == before != []


@pytest.mark.parametrize("bad", [
    {"x": {"kind": "source"}}, {"a.b": {"kind": "sink", "category": "nonsense"}}, {"a.b": "sink"},
    {"a.b": {"kind": "sink", "category": "ssrf", "arg": "0"}}, {"a.b": {"kind": "sink", "category": "ssrf", "arg": -1}},
    {"a.b\nimport os": {"kind": "source"}}, ["a.b"], None,
])
def test_malformed_rules_are_dropped(bad):
    assert lr.validate(bad) == {}


def answer(*items):
    return "Here you go:\n```json\n" + json.dumps(list(items)) + "\n```"


def test_only_labels_confirmed_twice_are_kept():
    good = {"name": "a.run", "kind": "sink", "category": "command_injection", "arg": 0, "parameter": "cmd"}
    flaky = {"name": "a.maybe", "kind": "source"}
    invented = {"name": "never.asked", "kind": "source"}
    replies = [answer(good, flaky, invented), answer(good)]
    found, done = learn.learn(["a.run", "a.maybe", "a.other"], lambda p: replies.pop(0), log=lambda *_: None)
    assert list(found) == ["a.run"] and len(done) == 3


def test_quota_error_keeps_nothing_unconfirmed():
    def llm(prompt, n=[0]):
        n[0] += 1
        if n[0] > 1:
            raise RuntimeError("429 RESOURCE_EXHAUSTED")
        return answer({"name": "a.run", "kind": "source"})
    assert learn.learn(["a.run"], llm, log=lambda *_: None)[0] == {}


def test_overloaded_model_is_asked_again():
    replies = [RuntimeError("503 UNAVAILABLE"), answer({"name": "a.run", "kind": "source"})]

    def llm(prompt):
        r = replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r
    assert learn.ask(llm, ["a.run"], waits=(0,)) == {"a.run": {"kind": "source"}}


def test_only_library_names_are_sent(tmp_path):
    (tmp_path / "billing.py").write_text("def charge_secret_customer(x):\n    return x\n")
    (tmp_path / "main.py").write_text("import billing, fabric\nfrom billing import charge_secret_customer\n"
                                      "billing.charge_secret_customer('4111')\ncharge_secret_customer(1)\n"
                                      "fabric.Connection('internal-host').run('deploy')\n")
    assert set(learn.collect([str(tmp_path)])) == {"fabric.Connection", "fabric.Connection().run"}
