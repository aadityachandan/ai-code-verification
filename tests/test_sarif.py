import json

from aiverify.cli import analyze_code, main
from aiverify.utils.sarif import to_sarif


def test_sarif_structure():
    data = analyze_code("import os\nos.system(input())\n", repair=False)
    sarif = to_sarif([("pkg/app.py", data)], base_dir=".")
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["id"] == "CommandInjection"
    assert "external/cwe/cwe-78" in rule["properties"]["tags"]
    res = run["results"][0]
    assert res["level"] == "error"
    loc = res["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "pkg/app.py" and loc["region"]["startLine"] == 2


def test_cli_sarif_and_fail_on(tmp_path):
    src = tmp_path / "v.py"
    src.write_text("x = input()\neval(x)\n")
    out = tmp_path / "r.sarif"
    assert main([str(src), "--scan-only", "--sarif", str(out), "--fail-on", "critical"]) == 1
    assert json.loads(out.read_text())["runs"][0]["results"]

    clean = tmp_path / "c.py"
    clean.write_text("def add(a, b):\n    return a + b\n")
    assert main([str(clean), "--scan-only", "--fail-on", "high"]) == 0
