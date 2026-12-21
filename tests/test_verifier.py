from aiverify.analyzer.engine import detect_issues
from aiverify.verifier.patch_verifier import PARTIAL, REJECTED, VERIFIED, PatchVerifier

V = PatchVerifier(max_examples=30)

ORIGINAL = """import os

def area(w: int, h: int):
    return w * h

def run(cmd: str):
    os.system(cmd)
    return len(cmd)
"""


def issues(code):
    return detect_issues(code)["issues"]


def test_syntax_error_rejected():
    r = V.verify(ORIGINAL, "def broken(:\n", issues(ORIGINAL))
    assert r.status == REJECTED and r.stage("syntax").status == "fail"


def test_safe_equivalent_patch_verified():
    patched = ORIGINAL.replace("import os", "import subprocess").replace(
        "os.system(cmd)", "subprocess.run([cmd])")
    r = V.verify(ORIGINAL, patched, issues(ORIGINAL))
    assert r.status == VERIFIED, r.feedback()
    assert r.resolved == ["OSCommand"]
    assert r.stage("behaviour").status == "pass"


def test_new_issue_is_rejected():
    patched = ORIGINAL.replace("os.system(cmd)", "os.system(cmd)\n    eval(cmd)")
    r = V.verify(ORIGINAL, patched, issues(ORIGINAL))
    assert r.status == REJECTED
    assert "EvalUsage" in r.new_issues or "EvalTainted" in r.new_issues or r.remaining


def test_behaviour_change_detected_with_counterexample():
    patched = ORIGINAL.replace("import os", "import subprocess").replace(
        "os.system(cmd)", "subprocess.run([cmd])").replace("return w * h", "return w + h")
    r = V.verify(ORIGINAL, patched, issues(ORIGINAL))
    assert r.status == PARTIAL
    beh = r.stage("behaviour")
    assert beh.status == "fail"
    diverged = beh.details["diverged"][0]
    assert diverged["function"] == "area" and diverged["counterexample"]
    assert "area" in r.feedback()


def test_removed_function_counts_as_divergence():
    patched = "def area(w: int, h: int):\n    return w * h\n"
    r = V.verify(ORIGINAL, patched, issues(ORIGINAL))
    assert r.stage("behaviour").status == "fail"


def test_sandbox_blocks_file_writes(tmp_path):
    target = tmp_path / "pwned.txt"
    code = f"open({str(target)!r}, 'w').write('x')\n\ndef f(a: int):\n    return a\n"
    r = V.verify(code, code, [])
    assert not target.exists()
    assert "open:write" in r.stage("behaviour").details["sink_calls"]


def test_sandbox_stubs_os_system(tmp_path):
    target = tmp_path / "shell.txt"
    code = f"import os\nos.system('echo hi > {target.as_posix()}')\n\ndef f(a: int):\n    return a\n"
    V.verify(code, code, [])
    assert not target.exists()


def test_infinite_loop_times_out_gracefully():
    code = "def f(a: int):\n    return a\n\nwhile True:\n    pass\n"
    r = PatchVerifier(behaviour_timeout=3).verify(code, code, [])
    assert r.stage("behaviour").status == "warn"


def test_script_level_code_is_behaviour_tested():
    original = "x = int(input())\ny = 10 / 0\n"
    patched = "x = int(input())\ny = 10 / 1\n"
    r = V.verify(original, patched, issues(original))
    beh = r.stage("behaviour")
    assert beh.status == "fail"
    assert beh.details["diverged"][0]["function"] == "<module>"


def test_script_level_equivalent_patch_passes():
    original = "import os\ncmd = input()\nos.system(cmd)\nn = len(cmd)\n"
    patched = "import subprocess\ncmd = input()\nsubprocess.run([\"echo\", cmd])\nn = len(cmd)\n"
    r = V.verify(original, patched, issues(original))
    assert r.status == VERIFIED, r.feedback()


def test_harness_error_is_reported_not_skipped(monkeypatch):
    import json
    import subprocess

    import aiverify.verifier.patch_verifier as pv
    fake = json.dumps({"functions": [{"function": "f", "status": "error",
                                      "reason": "FlakyStrategyDefinition: boom"}],
                       "load_errors": {}, "sink_calls": []})
    monkeypatch.setattr(pv.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 0, fake, ""))
    stage = V.check_behaviour("def f(a: int):\n    return a\n", "def f(a: int):\n    return a\n")
    assert stage.status == "warn" and "FlakyStrategyDefinition" in stage.message


def test_stubs_are_inactive_outside_code_under_test():
    # Hypothesis internals must see the real subprocess/os functions, otherwise newer
    # versions fail with FlakyStrategyDefinition and the behaviour stage is skipped.
    code = "def area(w: int, h: int):\n    return w * h\n"
    r = V.verify(code, code.replace("w * h", "w + h"), [])
    assert r.stage("behaviour").status == "fail"
    assert "subprocess.run" not in r.stage("behaviour").details["sink_calls"]
