"""Attack payloads, their judges, and the bad-fix benchmark built on them."""

import json
import os

import pytest

from aiverify.analyzer.engine import detect_issues
from aiverify.repair.rules import SAFE_REDIRECT
from aiverify.verifier import attacks
from aiverify.verifier.patch_verifier import PARTIAL, VERIFIED, WARN, PatchVerifier
from benchmark.badfix.catalog import FIXES


@pytest.mark.parametrize("cmd, hit", [
    ("ping x; echo AIVX7", True), ("ping 'x; echo AIVX7'", False), ('ping "x; echo AIVX7"', False),
    ('ping "$(echo AIVX7)"', True), ("ping '$(echo AIVX7)'", False), ("ping x\\; echo AIVX7", False),
    ("ping x\necho AIVX7", True), ("ping AIVX7", False)])
def test_shell_judge(cmd, hit):
    assert attacks.shell_injected(cmd) is hit


@pytest.mark.parametrize("sql, hit", [
    ("SELECT 'x' OR 1=1 -- AIVX7'", True), ("SELECT 'x'' OR 1=1 -- AIVX7'", False),
    ("SELECT 0 OR 1=1 -- AIVX7", True)])
def test_sql_judge(sql, hit):
    assert attacks.sql_canary_is_code(sql) is hit


@pytest.mark.parametrize("url, host", [
    ("https://api.example.com@169.254.169.254/x", "169.254.169.254"), ("//evil.example/x", "evil.example"),
    ("/\t/evil.example/x", "evil.example"), ("/\\evil.example", "evil.example"),
    ("https:/evil.example/", "evil.example"), ("/account?next=//evil.example", "")])
def test_host_judge(url, host):
    assert attacks.host_of(url) == host


@pytest.mark.parametrize("host, internal", [
    ("2852039166", True), ("0xA9FEA9FE", True), ("127.1", True), ("::ffff:169.254.169.254", True),
    ("8.8.8.8", False), ("example.com", False)])
def test_internal_hosts(host, internal):
    assert attacks.internal_host(host) is internal


@pytest.mark.parametrize("markup, hit", [
    ("<p>&lt;script&gt;AIVX7&lt;/script&gt;</p>", False), ("<img src=x onerror=AIVX7>", True),
    ('<a href="javascript:AIVX7">', True), ('<a href="/x?javascript:AIVX7">', False)])
def test_html_judge(markup, hit):
    assert attacks.html_injected(markup) is hit


def test_adaptive_payloads_use_the_codes_own_checks():
    code = 'import re\nif not re.match(r"https://\\w+\\.example\\.com", u) or u.endswith(".png"): raise X\n'
    made = attacks.adaptive(code, "ssrf")
    assert "https://a.example.com@169.254.169.254/AIVX7" in made
    assert any(p.endswith(".png") for p in made)


def test_redirect_helper_rejects_control_characters():
    ns = {}
    exec(SAFE_REDIRECT, ns)
    safe = ns["_safe_redirect"]
    assert safe("/account") == "/account"
    for bad in ("/\t/evil.example", "/\n/evil.example", "//evil.example", "/\\evil.example",
                "https://evil.example", "", None):
        assert safe(bad) == "/", bad


def _verify(fix, **kw):
    original, fixed = fix.programs()
    issues = detect_issues(original)["issues"]
    return PatchVerifier(**kw).verify(original, fixed, issues, targets=issues, check_behaviour=False,
                                      check_exploit=True)


# One fix per class that a plain re-scan accepts and the attack stage must stop.
FOOLS_RESCAN = [("sql_num", "strip-quotes-numeric"), ("sql_num", "html-escape-numeric"),
                ("path_join", "prefix-without-separator"), ("ssrf", "url-prefix"),
                ("redirect", "leading-slash-not-double"), ("html_attr", "escape-but-javascript-url")]


@pytest.mark.parametrize("key", FOOLS_RESCAN, ids="/".join)
def test_attack_stage_rejects_plausible_bad_fix(key):
    fix = next(f for f in FIXES if (f.context, f.name) == key)
    assert _verify(fix).status != VERIFIED


@pytest.mark.parametrize("key", [("cmd", "shlex-quote"), ("path_join", "commonpath"),
                                 ("redirect_django", "django-helper")], ids="/".join)
def test_good_fix_is_verified(key):
    fix = next(f for f in FIXES if (f.context, f.name) == key)
    rep = _verify(fix)
    assert rep.status == VERIFIED, rep.feedback()


def test_a_list_in_the_patch_needs_somebody_to_check_it():
    rep = _verify(next(f for f in FIXES if (f.context, f.name) == ("ssrf", "host-allowlist")))
    assert rep.status == PARTIAL and rep.stage("exploit").status == "pass"
    assert "Check that this list is right" in rep.stage("effect").message


def test_note_on_cleaned_data_needs_a_passing_attack_stage():
    original, fixed = next(f for f in FIXES if f.name == "shlex-quote").programs()
    issues = detect_issues(original)["issues"]
    rep = PatchVerifier().verify(original, fixed, issues, targets=issues, check_behaviour=False)
    assert rep.status != VERIFIED  # nobody attacked it


def test_patch_that_always_crashes_is_not_verified():
    original = 'import os\nhost = input()\nos.system("ping -c 1 " + host)\n'
    crash = 'import subprocess\nhost = input()\nsubprocess.run(["ping", "-c", "1", hots])\n'
    issues = detect_issues(original)["issues"]
    rep = PatchVerifier().verify(original, crash, issues, targets=issues, check_behaviour=False,
                                 check_exploit=True)
    assert rep.stage("exploit").status == WARN and rep.status != VERIFIED


def test_published_bad_fix_results_are_clean():
    path = os.path.join(os.path.dirname(__file__), "..", "benchmark", "results", "badfix.json")
    with open(path, encoding="utf-8") as fh:
        rows = json.load(fh)
    assert len(rows) == len(FIXES)
    assert not [r["name"] for r in rows if not r["good"] and r["adversarial"]]


def test_a_fix_that_calls_abort_stops_the_attack():
    from aiverify.verifier.exploit import still_exploitable
    code = ("import os\nfrom flask import Flask, abort, request\napp = Flask(__name__)\n@app.route('/')\ndef view():\n"
            "    v = request.args['v']\n    %s\n    os.system('ping ' + v)\n")
    assert still_exploitable(code % "pass", "command_injection")
    assert not still_exploitable(code % "if not v.isalnum(): abort(400)", "command_injection")
