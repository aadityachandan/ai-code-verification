from aiverify.cli import analyze_code, main


def test_analyze_code_rules_only_shape():
    data = analyze_code("import os\nos.system(input())\n", use_ai=False)
    for key in ("issues", "fixed_code", "syntax_check", "validation",
                "original_score", "fixed_score", "flow_edges", "repair"):
        assert key in data
    assert data["repair"]["attempts"][0]["source"] == "rules"


def test_analyze_code_syntax_error():
    assert analyze_code("def (:") == {"error": "Syntax Error in code"}


def test_cli_json(tmp_path, capsys):
    f = tmp_path / "t.py"
    f.write_text("x = 10 / 0\n")
    assert main([str(f), "--no-ai", "--json"]) == 0
    assert '"status"' in capsys.readouterr().out
