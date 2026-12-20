import textwrap

from analyzer.engine import detect_issues
from app import iter_python_files, main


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


def test_dockerfile_copies_every_package():
    """The image installs from an explicit COPY list; a package missing there breaks `pip install`."""
    import os
    import re
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "pyproject.toml"), encoding="utf-8") as f:
        packages = re.search(r"^packages = \[(.*?)\]", f.read(), re.M).group(1)
    top_level = {p.strip().strip('"').split(".")[0] for p in packages.split(",")}
    with open(os.path.join(root, "Dockerfile"), encoding="utf-8") as f:
        copied = set(re.findall(r"^COPY (\S+) \./", f.read(), re.M))
    assert top_level <= copied, f"missing from Dockerfile: {sorted(top_level - copied)}"
