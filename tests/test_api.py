import pytest

try:
    from fastapi.testclient import TestClient

    from aiverify.api.server import Settings, create_app
except Exception as exc:  # missing or broken fastapi/starlette install
    pytest.skip(f"FastAPI unavailable: {exc}", allow_module_level=True)

VULN = "import os\ncmd = input()\nos.system(cmd)\n"


def client(tmp_path, **overrides):
    settings = Settings(db_path=str(tmp_path / "scans.db"), api_key=None,
                        max_code_bytes=10_000, allow_execution=False, allow_ai=False)
    for k, v in overrides.items():
        setattr(settings, k, v)
    return TestClient(create_app(settings))


def test_health(tmp_path):
    r = client(tmp_path).get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and body["execution_enabled"] is False


def test_scan_finds_issue_and_is_stored(tmp_path):
    c = client(tmp_path)
    r = c.post("/v1/scan", json={"code": VULN, "filename": "x.py"})
    assert r.status_code == 200
    body = r.json()
    assert [i["issue"]["type"] for i in body["issues"]] == ["CommandInjection"]
    assert body["issues"][0]["issue"]["cwe"] == "CWE-78"

    history = c.get("/v1/scans").json()["items"]
    assert history[0]["id"] == body["id"] and history[0]["max_severity"] == "CRITICAL"
    stored = c.get(f"/v1/scans/{body['id']}").json()
    assert stored["result"]["issues"] and "code" not in stored  # code is never stored
    assert len(stored["code_sha256"]) == 64


def test_scan_sarif(tmp_path):
    r = client(tmp_path).post("/v1/scan/sarif", json={"code": VULN, "filename": "x.py"})
    assert r.json()["runs"][0]["results"][0]["ruleId"] == "CommandInjection"


def test_syntax_error_is_422(tmp_path):
    assert client(tmp_path).post("/v1/scan", json={"code": "def (:"}).status_code == 422


def test_size_limit(tmp_path):
    r = client(tmp_path, max_code_bytes=10).post("/v1/scan", json={"code": "x = 1\n" * 10})
    assert r.status_code == 413


def test_api_key_required_when_configured(tmp_path):
    c = client(tmp_path, api_key="s3cret-key")
    assert c.post("/v1/scan", json={"code": "x = 1\n"}).status_code == 401
    assert c.post("/v1/scan", json={"code": "x = 1\n"},
                  headers={"X-API-Key": "wrong"}).status_code == 401
    assert c.post("/v1/scan", json={"code": "x = 1\n"},
                  headers={"X-API-Key": "s3cret-key"}).status_code == 200
    assert c.get("/health").status_code == 200  # health stays public


def test_repair_without_execution(tmp_path):
    r = client(tmp_path).post("/v1/repair", json={"code": "x = eval('1+1')\n"})
    assert r.status_code == 200
    rep = r.json()["repair"]
    assert rep["status"] in ("VERIFIED", "PARTIAL")
    assert "ast.literal_eval" in rep["diff"]


def test_behaviour_check_refused_unless_enabled(tmp_path):
    payload = {"code": "x = eval('1+1')\n", "check_behaviour": True}
    assert client(tmp_path).post("/v1/repair", json=payload).status_code == 403
    r = client(tmp_path, allow_execution=True).post("/v1/repair", json=payload)
    assert r.status_code == 200


def test_unknown_scan_404(tmp_path):
    assert client(tmp_path).get("/v1/scans/nope").status_code == 404


def test_attempts_validated(tmp_path):
    r = client(tmp_path).post("/v1/repair", json={"code": "x = 1\n", "max_ai_attempts": 99})
    assert r.status_code == 422


def test_scan_is_triaged_by_default(tmp_path):
    body = client(tmp_path).post("/v1/scan", json={"code": VULN}).json()
    issue = body["issues"][0]
    assert issue["exploitability"]["attack_path"][0] == "input()"
    assert issue["explanation"]["mode"] == "extractive"
    plain = client(tmp_path).post("/v1/scan", json={"code": VULN, "triage": False}).json()
    assert "exploitability" not in plain["issues"][0]


def test_ai_explanations_not_used_when_ai_disabled(tmp_path, monkeypatch):
    import aiverify.repair.ai_repair as ai
    monkeypatch.setattr(ai, "gemini_text_llm", lambda: (_ for _ in ()).throw(AssertionError))
    r = client(tmp_path).post("/v1/scan", json={"code": VULN, "explain_with_ai": True})
    assert r.status_code == 200 and r.json()["issues"][0]["explanation"]["mode"] == "extractive"


def test_exploit_confirmation_gated_by_execution_setting(tmp_path):
    payload = {"code": VULN, "confirm_exploits": True}
    assert client(tmp_path).post("/v1/scan", json=payload).status_code == 403
    r = client(tmp_path, allow_execution=True).post("/v1/scan", json=payload)
    assert r.status_code == 200
    assert r.json()["issues"][0]["exploit"]["status"] == "CONFIRMED"


def test_root_redirects_to_docs(tmp_path):
    r = client(tmp_path).get("/", follow_redirects=False)
    assert r.status_code in (302, 307) and r.headers["location"] == "/app/"
    assert "<title>aiverify</title>" in client(tmp_path).get("/app/").text
    assert client(tmp_path, platform=False).get("/", follow_redirects=False).headers["location"] == "/docs"
