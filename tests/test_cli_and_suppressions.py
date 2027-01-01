import textwrap

import pytest

from aiverify.analyzer.engine import detect_issues
from aiverify.cli import iter_python_files, main


def types(code):
    return [i["type"] for i in detect_issues(textwrap.dedent(code))["issues"]]


def test_inline_ignore_all():
    res = detect_issues("x = input()\neval(x)  # aiverify: ignore\n")
    assert res["issues"] == [] and res["suppressed"] == 1


def test_inline_ignore_specific_type():
    assert types("x = input()\neval(x)  # aiverify: ignore[OSCommand]\n") == ["EvalTainted"]
    assert types("x = input()\neval(x)  # aiverify: ignore[EvalTainted]\n") == []


def test_nosec_is_honoured():
    assert types("import os\nos.system('ls')  # nosec\n") == []


def test_label_values_are_not_secrets():
    assert types('SEV = {"HardcodedSecret": "HIGH", "secret_cwe": "CWE-798"}\n') == []
    assert types('password = "hunter22"\n') == ["HardcodedSecret"]


def test_iter_python_files_excludes(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "a.py").write_text("x = 1\n")
    (tmp_path / "pkg" / "test_a.py").write_text("x = 1\n")
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "lib.py").write_text("x = 1\n")
    (tmp_path / "notes.txt").write_text("hi")
    found = sorted(p.replace("\\", "/").split("/")[-1]
                   for p in iter_python_files([str(tmp_path)], ["test_*"]))
    assert found == ["a.py"]


def test_cli_multiple_paths_and_missing(tmp_path, capsys):
    a = tmp_path / "a.py"
    b = tmp_path / "b.py"
    a.write_text("x = 1\n")
    b.write_text("eval(input())\n")
    assert main([str(a), str(b), "--scan-only", "-q"]) == 0
    out = capsys.readouterr().out
    assert "2 file(s) scanned, 1 finding(s)" in out and "a.py" not in out.split("File:")[-1]
    assert main([str(tmp_path / "missing.py"), "--scan-only"]) == 2


def test_dockerfile_copies_the_package():
    """The image installs from an explicit COPY list; the package must be in it, and every
    subpackage must be importable from the installed tree (has an __init__.py)."""
    import os
    import re
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "Dockerfile"), encoding="utf-8") as f:
        copied = set(re.findall(r"^COPY (\S+) \./", f.read(), re.M))
    assert "aiverify" in copied
    for dirpath, dirs, files in os.walk(os.path.join(root, "aiverify")):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        if any(f.endswith(".py") for f in files):
            assert "__init__.py" in files, f"{dirpath} is not a package"


# ---- PR mode: new findings only ----------------------------------------------

import subprocess as _sp  # noqa: E402

from aiverify.utils.baseline import fingerprints, keep_new, markdown_summary  # noqa: E402


def test_fingerprints_survive_line_shifts():
    a = [{"type": "OSCommand", "line": 2}]
    b = [{"type": "OSCommand", "line": 4}]
    assert fingerprints(a, "import os\nos.system(x)\n") == \
        fingerprints(b, "import os\n\n\nos.system(x)\n")


def test_keep_new_against_git_baseline(tmp_path, monkeypatch):
    if _sp.run(["git", "--version"], capture_output=True).returncode != 0:
        pytest.skip("git not available")
    monkeypatch.chdir(tmp_path)
    git = lambda *a: _sp.run(["git", *a], check=True, capture_output=True)
    git("init", "-q")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    f = tmp_path / "m.py"
    f.write_text("import os\nos.system(input())\n")
    git("add", ".")
    git("commit", "-qm", "base")
    f.write_text("import os\n\nos.system(input())\neval(input())\n")
    from aiverify.cli import analyze_code
    results = [(str(f), analyze_code(f.read_text(), repair=False))]
    assert keep_new(results, "HEAD") == 1
    assert [r["issue"]["type"] for r in results[0][1]["issues"]] == ["EvalTainted"]
    md = markdown_summary(results, str(tmp_path))
    assert "1 new finding" in md and "`m.py:4`" in md


FINDINGS = [{"type": "SQLInjection", "line": 6, "status": "VERIFIED", "reason": ""},
            {"type": "SSRFRisk", "line": 9, "status": "OPEN", "reason": "No automatic fix"}]


def repaired(findings, status="PARTIAL"):
    return {"issues": [{"issue": {"type": f["type"], "line": f["line"], "message": "m"}, "fix": "f", "severity": "HIGH", "confidence": 80} for f in findings],
            "original_score": 50, "fixed_score": 90,
            "repair": {"status": status, "findings": findings, "attempts": [], "ai_error": None, "diff": "--- a\n+++ b\n"}}


def test_the_report_has_a_result_for_each_bug(capsys):
    from aiverify.cli import print_report
    print_report("shop.py", repaired(FINDINGS))
    out = capsys.readouterr().out
    assert "✅ Result" not in out and "Result: PARTIAL" in out  # a green tick is only for verified fixes
    assert "1 of 2 finding(s) fixed and verified" in out
    assert "✅ SQLInjection (line 6): fixed and verified" in out
    assert "❌ SSRFRisk (line 9): still there. No automatic fix" in out


def test_pull_request_comment_shows_fixes_that_are_verified_on_their_own(tmp_path):
    path = str(tmp_path / "shop.py")
    md = markdown_summary([(path, repaired(FINDINGS))], str(tmp_path))
    assert "Verified fix for <code>shop.py</code> (1 of 2 findings)" in md
    unsure = [FINDINGS[0], {**FINDINGS[1], "status": "PARTIAL"}]  # the diff also holds a change nobody could verify
    assert "Verified fix" not in markdown_summary([(path, repaired(unsure))], str(tmp_path))
    done = [FINDINGS[0]]
    assert "Verified fix for <code>shop.py</code></summary>" in markdown_summary([(path, repaired(done, "VERIFIED"))], str(tmp_path))
