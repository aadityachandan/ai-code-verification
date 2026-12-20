import json

from aiverify.repair.ai_repair import AIRepair, build_prompt, parse_patch

GOOD = {"fixed_code": "x = 1\n", "explanation": "fixed", "confidence": 120,
        "addressed_issues": ["EvalUsage"]}


def test_parse_dict():
    p = parse_patch(GOOD)
    assert p.code == "x = 1\n" and p.confidence == 100  # clamped


def test_parse_fenced_json_text():
    p = parse_patch("```json\n" + json.dumps(GOOD) + "\n```")
    assert p is not None and p.explanation == "fixed"


def test_parse_invalid_returns_none():
    assert parse_patch("not json") is None
    assert parse_patch({"explanation": "missing code"}) is None


def test_prompt_contains_issues_and_feedback():
    prompt = build_prompt("eval(x)", [{"type": "EvalUsage", "line": 1, "message": "m"}],
                          feedback="Issues still present: EvalUsage")
    assert "[EvalUsage] line 1" in prompt
    assert "REJECTED" in prompt and "Issues still present" in prompt


def test_unavailable_without_key(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr("aiverify.repair.ai_repair._get_api_key", lambda: None)
    ai = AIRepair()
    assert not ai.available
    assert ai.generate_patch("x", []) is None


def test_backend_exception_is_captured():
    class Boom:
        def complete(self, prompt):
            raise RuntimeError("quota")

    ai = AIRepair(backend=Boom())
    assert ai.generate_patch("x", []) is None
    assert "quota" in ai.error


def test_invalid_key_is_fatal_and_stops_loop():
    from aiverify.repair.repair_loop import RepairAgent

    class BadKey:
        calls = 0

        def complete(self, prompt):
            BadKey.calls += 1
            raise RuntimeError("400 INVALID_ARGUMENT. API_KEY_INVALID")

    ai = AIRepair(backend=BadKey())
    result = RepairAgent(ai=ai, max_ai_attempts=3, check_behaviour=False).run(
        "def f(x):\n    try:\n        return x\n    except:\n        pass\n",
        [{"type": "EmptyExcept", "line": 4, "message": "m"}])
    assert ai.fatal and BadKey.calls == 1
    assert "API_KEY_INVALID" in result.ai_error
