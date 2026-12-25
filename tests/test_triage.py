import json
import os
import textwrap

import pytest

from aiverify.analyzer.engine import detect_issues
from aiverify.cli import analyze_code, main
from aiverify.triage import triage_issues
from aiverify.triage.exploitability import LIKELY, REVIEW, UNLIKELY, CodeContext, attack_path, score_issue
from aiverify.triage.explain import citations_valid, explain, extractive
from aiverify.triage.retriever import KB_PATH, default_index, query_for, retrieve

WEB = textwrap.dedent('''
    from flask import Flask, request
    import os
    app = Flask(__name__)

    @app.route("/ping")
    def ping():
        host = request.args["host"]
        cmd = "ping " + host
        os.system(cmd)
''')


def scored(code):
    res = detect_issues(textwrap.dedent(code))
    ctx = CodeContext(textwrap.dedent(code))
    return [(i, score_issue(i, ctx, res["flow_edges"])) for i in res["issues"]]


# ------------------------------------------------------------ provenance --

def test_sources_recorded_through_assignments():
    [(issue, ex)] = scored(WEB)
    assert issue["sources"] == ["request.args"]
    assert ex.attack_path == ["request.args", "host", "cmd", "os.system() (line 10)"]


def test_sources_through_function_return_and_parameter():
    [(i, ex)] = scored("def get():\n    v = input()\n    return v\neval(get())\n")
    assert i["sources"] == ["input()"] and ex.attack_path[0] == "input()"
    assert ex.attack_path[-1] == "eval() (line 4)"
    [(i, ex)] = scored("import os\ndef run(c):\n    os.system(c)\nrun(input())\n")
    assert i["sources"] == ["input()"] and ex.attack_path == ["input()", "c", "os.system() (line 3)"]


def test_module_alias_resolved_and_local_name_not_confused():
    code = "import subprocess as sp\nsp.run(input(), shell=True)\n"
    assert [i["type"] for i in detect_issues(code)["issues"]] == ["CommandInjection"]
    code = "import os\ndef run(c):\n    os.system(c)\nrun(input())\n"
    assert [i["line"] for i in detect_issues(code)["issues"]] == [3]  # local run() is not subprocess.run


def test_from_import_alias_is_resolved():
    assert [i["type"] for i in detect_issues("from os import system as sh\nsh(input())\n")["issues"]] \
        == ["CommandInjection"]
    assert [i["type"] for i in detect_issues("from pickle import loads\nloads(input())\n")["issues"]] \
        == ["UnsafeDeserialization"]


# --------------------------------------------------------------- scoring --

def test_web_reachable_outranks_cli_outranks_constant():
    web = scored(WEB)[0][1]
    cli = scored("import sys, os\nos.system(sys.argv[1])\n")[0][1]
    unknown = scored("import os\ndef run(c):\n    os.system(c)\n")[0][1]
    const = scored("import os\nos.system('ls')\n")[0][1]
    assert web.score > cli.score > unknown.score > const.score
    assert (web.label, const.label) == (LIKELY, UNLIKELY)
    assert unknown.label == REVIEW
    assert web.web_handler and web.function == "ping"
    assert any("web request handler ping()" in r for r in web.rationale)


def test_scores_are_bounded_and_explained():
    for code in (WEB, "password = 'hunter22'\n", "def f(x):\n    return x / 0\n"):
        for _, ex in scored(code):
            assert 0 <= ex.score <= 10 and ex.rationale and ex.rationale[0].startswith("Impact")


def test_attack_path_shortest_and_missing():
    edges = [{"from": "a", "to": "b"}, {"from": "b", "to": "s"}, {"from": "a", "to": "s"}]
    assert attack_path(edges, ["a"], "s") == ["a", "s"]
    assert attack_path(edges, ["x"], "s") == [] and attack_path(edges, ["a"], None) == []


# ------------------------------------------------------------- retrieval --

def test_knowledge_base_json_matches_source():
    from aiverify.triage.kb import build_kb
    with open(KB_PATH, encoding="utf-8") as f:
        assert json.load(f) == build_kb.E, "run: python -m triage.kb.build_kb"
    for d in build_kb.E:
        assert d["url"].startswith("https://") and d["source"]


@pytest.mark.parametrize("issue,cwe", [
    ({"type": "SQLInjection", "message": "Attacker-controlled input reaches cursor.execute()"}, "CWE-89"),
    ({"type": "UnsafeDeserialization", "message": "Attacker-controlled input reaches pickle.loads()"}, "CWE-502"),
    ({"type": "PathTraversal", "message": "Attacker-controlled input reaches open()"}, "CWE-22"),
    ({"type": "HardcodedSecret", "message": "Possible hardcoded secret"}, "CWE-798"),
    ({"type": "EvalTainted", "message": "Attacker-controlled input reaches eval()"}, "CWE-95"),
])
def test_bm25_finds_cwe_from_text_alone(issue, cwe):
    top = default_index().search(query_for(issue), k=1)
    assert top and top[0][1]["cwe"] == cwe


def test_retrieve_keeps_to_finding_cwe_and_reads_in_order():
    hits = retrieve({"type": "CommandInjection", "message": "reaches os.system()", "cwe": "CWE-78"})
    assert {h["cwe"] for h in hits} == {"CWE-78"}
    assert [h["section"] for h in hits] == ["definition", "python", "fix"]


# ----------------------------------------------------------- explanation --

PASSAGES = retrieve({"type": "CommandInjection", "message": "os.system", "cwe": "CWE-78"})


def test_extractive_explanation_is_fully_cited():
    text = extractive({}, PASSAGES)
    assert citations_valid(text, len(PASSAGES)) and "Fix:" in text


def test_llm_answer_accepted_only_with_valid_citations():
    ok = explain({}, PASSAGES, llm=lambda p: "Shell metacharacters run commands [1]. Use a list [3].")
    assert ok["mode"] == "llm-grounded"
    for bad in ("No citations at all.", "Cites a passage that was not given [9]."):
        r = explain({}, PASSAGES, llm=lambda p, bad=bad: bad)
        assert r["mode"].startswith("extractive") and "rejected" in r["mode"]


def test_llm_failure_degrades_to_extractive():
    def boom(_):
        raise ConnectionError("offline")
    r = explain({}, PASSAGES, llm=boom)
    assert r["mode"] == "extractive (LLM unavailable: ConnectionError)" and r["text"]


def test_prompt_contains_only_given_passages():
    seen = {}
    explain({"type": "X", "line": 1, "message": "m"}, PASSAGES,
            llm=lambda p: seen.setdefault("p", p) and "ok [1]")
    for i, p in enumerate(PASSAGES, 1):
        assert f"[{i}] ({p['source']})" in seen["p"]
    assert "Use ONLY the numbered reference passages" in seen["p"]


# ------------------------------------------------------------ integration --

def test_triage_issues_ranks_and_does_not_mutate():
    code = WEB + "\nos.system('ls')\n"
    res = detect_issues(code)
    before = json.dumps(res["issues"], sort_keys=True)
    out = triage_issues(code, res["issues"], res["flow_edges"])
    assert [i["type"] for i in out] == ["CommandInjection", "OSCommand"]
    assert json.dumps(res["issues"], sort_keys=True) == before


def test_analyze_code_triage_and_cli_min_score(tmp_path, capsys):
    data = analyze_code(WEB + "\nos.system('ls')\n", repair=False, triage=True)
    assert data["issues"][0]["exploitability"]["label"] == LIKELY
    assert data["issues"][0]["explanation"]["references"][0]["url"].startswith("https://cwe.mitre.org")
    assert "exploitability" not in analyze_code(WEB, repair=False)["issues"][0]

    f = tmp_path / "w.py"
    f.write_text(WEB + "\nos.system('ls')\n")
    sarif = tmp_path / "o.sarif"
    assert main([str(f), "--scan-only", "--min-score", "7", "--sarif", str(sarif)]) == 0
    out = capsys.readouterr().out
    assert "1 finding(s)" in out and "Exploitability: 9.4/10" in out
    [res] = json.loads(sarif.read_text())["runs"][0]["results"]
    assert res["rank"] == 94.0 and res["properties"]["exploitability"] == 9.4
    assert "request.args -> host -> cmd" in res["message"]["text"]


def test_triage_eval_regression():
    from benchmark.triage_eval import collect, ranking_report, retrieval_report
    from benchmark.run import load_cases
    rows = collect(load_cases(os.path.join(os.path.dirname(__file__), "..", "benchmark", "cases")))
    rep = ranking_report(rows)["rankers"]
    # Floors, not "better than severity": the corpus yields only 8 noise findings, too few to
    # tell the two rankers apart.
    ours = rep["exploitability (Phase 5)"]
    assert ours["roc_auc"] >= 0.78 and ours["average_precision"] >= 0.95
    assert retrieval_report(rows)["BM25 + query expansion"]["accuracy_at_1"] >= 0.9
