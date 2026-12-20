import subprocess
import sys

import pytest

from benchmark.run import (CATEGORIES, Case, Finding, ToolRun, combine, load_cases, metrics,
                           run_ours, score)


def test_metrics_math():
    m = metrics(tp=8, fp=2, fn=2, tn=8)
    assert m["precision"] == 0.8 and m["recall"] == 0.8 and m["f1"] == 0.8
    assert m["fpr"] == 0.2 and m["youden"] == 0.6


def test_metrics_zero_division_safe():
    assert metrics(0, 0, 0, 0)["f1"] == 0.0


def test_corpus_is_labelled_and_balanced():
    cases = load_cases("benchmark/cases")
    assert len(cases) >= 80
    assert sum(c.split == "holdout" for c in cases) >= 30
    assert {c.category for c in cases} == set(CATEGORIES)
    for cat in CATEGORIES:
        sub = [c for c in cases if c.category == cat]
        assert any(c.vulnerable for c in sub) and any(not c.vulnerable for c in sub)
        # file name prefix must agree with the label on line 1
        for c in sub:
            fname = c.rel.split("/")[1]
            assert fname.startswith("holdout_") == (c.split == "holdout"), c.rel
            fname = fname.removeprefix("holdout_")
            assert fname.startswith("vuln_" if c.vulnerable else "safe_"), c.rel


def test_missing_label_rejected(tmp_path):
    (tmp_path / "x.py").write_text("print(1)\n")
    with pytest.raises(ValueError):
        load_cases(str(tmp_path))


def _case(rel, cat, vuln):
    return Case(rel, rel, cat, vuln, "input")


def test_score_counts_only_matching_category():
    cases = [_case("a", "sql_injection", True), _case("b", "sql_injection", False)]
    run = ToolRun("t", {
        "a": [Finding("code_injection", "X", 1, True)],    # wrong class -> FN + noise
        "b": [Finding("sql_injection", "Y", 1, False)],    # FP in 'all', ignored in 'high'
    })
    all_ = score(cases, run, "all")
    assert all_["overall"]["fn"] == 1 and all_["overall"]["fp"] == 1
    assert all_["off_category_findings"] == 1
    assert score(cases, run, "high")["overall"]["tn"] == 1


def test_combine_unions_findings():
    a = ToolRun("a", {"x": [Finding("sql_injection", "A", 1, True)]})
    b = ToolRun("b", {"x": [Finding("path_traversal", "B", 1, True)], "y": []})
    c = combine("c", a, b)
    assert len(c.findings["x"]) == 2 and c.findings["y"] == []


def test_our_tool_runs_on_corpus():
    cases = load_cases("benchmark/cases")
    run = run_ours(cases)
    s = score(cases, run, "all")["overall"]
    assert s["tp"] + s["fp"] + s["fn"] + s["tn"] == len(cases)


@pytest.mark.skipif(
    subprocess.run([sys.executable, "-m", "bandit", "--version"], capture_output=True).returncode != 0,
    reason="bandit not installed")
def test_full_benchmark_cli(tmp_path):
    from benchmark.run import main
    assert main(["--out", str(tmp_path)]) == 0
    report = (tmp_path / "RESULTS.md").read_text(encoding="utf-8")
    assert "Bandit" in report and "Combined" in report and "Held-out" in report
