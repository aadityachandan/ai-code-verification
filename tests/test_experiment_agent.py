"""The investigating agent, with a scripted model."""

import json

from experiments.agent.investigate import FALSE_ALARM, REAL, UNCLEAR, Code, investigate, rank

FILES = {
    "app/views.py": "from app.tables import table_for\n\n\ndef show(request):\n    name = table_for(request.GET['kind'])\n"
                    "    return cursor.execute('SELECT * FROM ' + name)\n",
    "app/tables.py": "TABLES = {'a': 'apples', 'b': 'bananas'}\n\n\ndef table_for(kind):\n    return TABLES[kind]\n",
}
ISSUE = {"type": "SQLInjection", "cwe": "CWE-89", "severity": "CRITICAL", "line": 6, "message": "Attacker-controlled input reaches SQL execute()",
         "sources": ["request.GET"], "taint": "tainted"}


def scripted(*answers):
    prompts, left = [], list(answers)

    def llm(prompt):
        prompts.append(prompt)
        return left.pop(0)
    return llm, prompts


def test_it_reads_what_it_asks_for_and_must_quote_the_code():
    llm, prompts = scripted('{"tool": "definition", "name": "table_for"}', '{"tool": "definition", "name": "TABLES"}',
                            json.dumps({"verdict": "false_alarm", "reason": "Only two fixed names.", "evidence": ["    5     return TABLES[kind]"]}))
    out = investigate(Code(FILES), "app/views.py", ISSUE, llm)
    assert out.verdict == FALSE_ALARM and out.evidence == ["return TABLES[kind]"]
    assert "return TABLES[kind]" not in prompts[0] and "return TABLES[kind]" in prompts[1] and "bananas" in prompts[2]
    assert out.steps == ["definition table_for", "definition TABLES"]


def test_a_verdict_without_real_evidence_does_not_count():
    for evidence in (["name = escape(name)"], [], None, ["return"], [3]):
        llm, _ = scripted(json.dumps({"verdict": "false_alarm", "reason": "It is escaped.", "evidence": evidence}))
        assert investigate(Code(FILES), "app/views.py", ISSUE, llm).verdict == UNCLEAR


def test_a_model_that_talks_too_long_or_nonsense():
    llm, prompts = scripted(*['{"tool": "callers", "name": "show"}'] * 3)
    assert investigate(Code(FILES), "app/views.py", ISSUE, llm, steps=2).verdict == UNCLEAR
    assert "You already asked" in prompts[2] and "Give your verdict now" in prompts[2]
    llm, _ = scripted("I think it is fine.")
    assert investigate(Code(FILES), "app/views.py", ISSUE, llm).verdict == UNCLEAR


def test_it_only_reads_the_project():
    llm, prompts = scripted('{"tool": "lines", "file": "../../etc/passwd", "start": 1, "end": 5}', '{"tool": "shell", "name": "ls"}',
                            'Sure:\n```json\n{"verdict": "real", "reason": "x", "evidence": ["name = table_for(request.GET[\'kind\'])"]}\n```')
    assert investigate(Code(FILES), "app/views.py", ISSUE, llm).verdict == REAL
    assert "There is no file" in prompts[1] and "Unknown tool" in prompts[2]


def test_ranking_moves_false_alarms_down_and_drops_nothing():
    rows = [{"n": 1, "investigation": {"verdict": FALSE_ALARM}}, {"n": 2}, {"n": 3, "investigation": {"verdict": REAL}},
            {"n": 4, "investigation": {"verdict": UNCLEAR}}]
    assert [r["n"] for r in rank(rows)] == [2, 3, 4, 1]
