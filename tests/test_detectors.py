from aiverify.analyzer.engine import detect_issues


def types(code):
    return [i["type"] for i in detect_issues(code)["issues"]]


def test_tainted_eval_through_assignments():
    code = "a = input()\nb = a\nc = b\neval(c)\n"
    assert "EvalTainted" in types(code)


def test_untainted_eval_is_risk_only():
    assert types("eval('1+1')\n") == ["EvalUsage"]


def test_os_system_detected():
    assert "OSCommand" in types("import os\nos.system('ls')\n")


def test_division_by_zero():
    assert "DivisionByZero" in types("x = 10 / 0\n")


def test_clean_code_has_no_issues():
    assert types("def add(a, b):\n    return a + b\n") == []


def test_syntax_error_returns_none():
    assert detect_issues("def (:\n") is None
