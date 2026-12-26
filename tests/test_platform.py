"""The web platform, end to end against a simulated GitHub."""

import io
import tarfile
import time

import pytest

try:
    from fastapi.testclient import TestClient

    from aiverify.api.server import Settings, create_app
except Exception as exc:  # missing or broken fastapi/starlette install
    pytest.skip(f"FastAPI unavailable: {exc}", allow_module_level=True)

from aiverify.platform import github as gh
from aiverify.platform.github import GitHub, GitHubError, parse_repo
from tests.fake_github import DEMO, FakeGitHub

KEY = {"X-API-Key": "k"}
URL = {"url": "https://github.com/acme/shop"}


@pytest.fixture
def fake():
    f = FakeGitHub()
    yield f
    f.server.shutdown()
    f.server.server_close()


@pytest.fixture
def client(tmp_path, fake):
    app = create_app(Settings(api_key="k", db_path=str(tmp_path / "a.db"), platform=True, github_token=fake.token,
                              platform_db=str(tmp_path / "p.db"), github_api=fake.url))
    with TestClient(app, headers=KEY) as c:
        yield c


def wait(client, run):
    for _ in range(600):
        run = client.get(f"/api/runs/{run['id']}").json()
        if run["status"] in ("done", "failed"):
            return run
        time.sleep(0.1)
    raise AssertionError(run)


def test_scan_fix_and_pull_request(client, fake):
    project = client.post("/api/projects", json=URL).json()
    run = wait(client, project["latest"])
    assert run["status"] == "done", run
    assert run["files"] == 3 and run["new"] is None  # tests/ is skipped; nothing to compare a first scan with

    found = client.get(f"/api/runs/{run['id']}/findings").json()
    kinds = {(f["path"], f["type"]) for f in found if f["severity"] == "CRITICAL"}
    assert kinds == {("shop/db.py", "SQLInjection"), ("shop/reports.py", "CommandInjection"), ("shop/web.py", "OpenRedirect")}

    sql = next(f for f in found if f["type"] == "SQLInjection")
    detail = client.get(f"/api/findings/{sql['id']}").json()
    assert any("shop.web" in s for s in detail["detail"]["sources"])  # the input enters in another file
    assert client.post(f"/api/findings/{sql['id']}/pull-request").status_code == 409  # no fix yet

    fix = client.post(f"/api/findings/{sql['id']}/fix").json()
    assert fix["status"] == "CHECKED" and "code" not in fix
    changed = [line for line in fix["diff"].splitlines() if line[:1] in "+-" and line[:3] not in ("+++", "---")]
    assert len(changed) == 2

    url = client.post(f"/api/findings/{sql['id']}/pull-request").json()["url"]
    assert client.post(f"/api/findings/{sql['id']}/pull-request").json()["url"] == url and len(fake.pulls) == 1
    pull = fake.pulls[0]
    assert pull["base"] == "main" and "run your tests" in pull["body"]
    branch = fake.branches[pull["head"]]
    assert "# opened per request" in branch["shop/db.py"] and "title = ?" in branch["shop/db.py"]
    assert {p for p in branch if branch[p] != fake.files[p]} == {"shop/db.py"}

    command = next(f for f in found if f["type"] == "CommandInjection")
    assert "still chooses an argument" in client.post(f"/api/findings/{command['id']}/fix").json()["caution"]

    # The fix is merged: the next scan knows what is gone
    fake.files = branch
    after = wait(client, client.post(f"/api/projects/{project['id']}/runs").json())
    assert (after["new"], after["gone"]) == (0, 1)
    assert client.post(f"/api/findings/{next(f for f in found if f['type'] == 'OpenRedirect')['id']}/fix").status_code == 409
    assert len(client.get(f"/api/projects/{project['id']}").json()["runs"]) == 2

    assert client.delete(f"/api/projects/{project['id']}").status_code == 204
    assert client.get(f"/api/runs/{run['id']}").status_code == 404


def test_repository_that_does_not_exist(client):
    run = client.post("/api/projects", json={"url": "github.com/acme/nothing"}).json()["latest"]
    run = wait(client, run)
    assert run["status"] == "failed" and "not found" in run["error"]


def test_every_route_needs_the_key(client):
    for method, path in [("get", "/api/projects"), ("post", "/api/projects"), ("get", "/api/settings"),
                         ("get", "/api/findings/x"), ("post", "/api/findings/x/pull-request")]:
        assert client.request(method, path, headers={"X-API-Key": "wrong"}).status_code == 401


def test_token_without_a_key_is_refused(tmp_path):
    with pytest.raises(RuntimeError, match="AIVERIFY_API_KEY"):
        create_app(Settings(api_key=None, db_path=str(tmp_path / "a.db"), github_token="t"))


def test_no_token_means_no_pull_requests(tmp_path):
    c = TestClient(create_app(Settings(api_key=None, db_path=str(tmp_path / "a.db"), github_token=None)))
    assert c.get("/api/settings").json() == {"can_open_pull_requests": False}
    assert c.post("/api/findings/x/pull-request").status_code == 403


@pytest.mark.parametrize("url", [
    "https://github.com/acme/shop", "github.com/acme/shop.git", "http://www.github.com/acme/shop/"])
def test_addresses(url):
    assert parse_repo(url) == ("acme", "shop")


@pytest.mark.parametrize("url", [
    "https://evil.example/acme/shop", "https://github.com.evil.example/a/b", "https://github.com/a", "file:///etc/passwd",
    "https://github.com/a/..", "https://github.com/a/b/../../c", "https://user@evil.example/github.com/a/b",
    "https://github.com/a/b?x=1", "http://127.0.0.1/github.com/a/b"])
def test_other_addresses_are_refused(url):
    with pytest.raises(GitHubError):
        parse_repo(url)


def archive(*members):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, data, kind in members:
            info = tarfile.TarInfo(name)
            info.type, info.size = kind, len(data)
            if kind == tarfile.SYMTYPE:
                info.linkname, info.size = "/etc/passwd", 0
            tar.addfile(info, io.BytesIO(data) if info.size else None)
    return out.getvalue()


def read(fake):
    return GitHub(api=fake.url).python_files("acme", "shop", fake.sha, lambda p: True)


def test_hostile_archives(fake, monkeypatch):
    fake.archive = archive(("r/ok.py", b"x = 1", tarfile.REGTYPE), ("r/../../up.py", b"x", tarfile.REGTYPE),
                           ("r/link.py", b"", tarfile.SYMTYPE), ("r/latin.py", b"\xff", tarfile.REGTYPE))
    assert read(fake) == {"ok.py": "x = 1"}
    fake.archive = b"not an archive"
    with pytest.raises(GitHubError, match="unreadable"):
        read(fake)
    fake.archive = archive(("r/zeros.bin", bytes(5_000_000), tarfile.REGTYPE))
    monkeypatch.setattr(gh, "MAX_UNPACKED", 1_000_000)
    with pytest.raises(GitHubError, match="too large"):
        read(fake)
    fake.archive = None
    monkeypatch.setattr(gh, "MAX_ARCHIVE", 100)
    with pytest.raises(GitHubError, match="too large"):
        read(fake)


def test_token_is_not_sent_to_the_archive_host(fake):
    other = FakeGitHub(DEMO)
    handler = fake.server.RequestHandlerClass
    normal = handler.do_GET

    def do_get(self):
        if "/tarball/" in self.path:
            fake.tokens.append(self.headers.get("Authorization"))
            self.send_response(302)
            self.send_header("Location", other.url + self.path)
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            normal(self)
    handler.do_GET = do_get
    assert GitHub("secret", fake.url).python_files("acme", "shop", fake.sha, lambda p: True)
    assert fake.tokens[-1] == "Bearer secret" and other.tokens == [None]
    other.server.shutdown()
