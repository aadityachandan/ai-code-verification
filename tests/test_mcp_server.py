"""The MCP server: its arguments come from a model, so it must not run code or leave the workspace."""

import asyncio
import os
import sys

import pytest

from aiverify import mcp_server
from aiverify.verifier import sandbox

PING = 'import subprocess\nhost = input()\nsubprocess.run("ping " + host, shell=True)\n'
FIXED = 'import subprocess\nhost = input()\nsubprocess.run(["ping", "--", host])\n'


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    root = tmp_path / "work"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "__init__.py").write_text("")
    (root / "pkg" / "ask.py").write_text("def ask():\n    return input()\n")
    (root / "main.py").write_text("import os\nfrom pkg.ask import ask\nos.system(ask())\n")
    (tmp_path / "secret.py").write_text("password = 'hunter2hunter2'\n")
    monkeypatch.setenv("AIVERIFY_MCP_ROOT", str(root))
    return root


@pytest.fixture
def no_execution(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("submitted code was executed")
    for module in ("aiverify.verifier.exploit", "aiverify.verifier.patch_verifier"):
        monkeypatch.setattr(f"{module}.run_harness", refuse)
    monkeypatch.delenv("AIVERIFY_MCP_EXECUTE", raising=False)


def test_scan_code():
    out = mcp_server.scan_code(PING)
    assert out["total"] == 1
    assert out["findings"][0]["cwe"] == "CWE-78"
    with pytest.raises(ValueError, match="syntax"):
        mcp_server.scan_code("def (")
    with pytest.raises(ValueError, match="larger"):
        mcp_server.scan_code("x = 1\n" * 100_000)


def test_scan_path_follows_data_between_files(workspace):
    out = mcp_server.scan_path(".")
    assert out["files_scanned"] == 3
    assert [f["file"] for f in out["findings"] if f["type"] == "CommandInjection"] == ["main.py"]


@pytest.mark.parametrize("path", ["..", "../secret.py", "pkg/../../secret.py", os.path.abspath(os.sep)])
def test_scan_path_stays_in_the_workspace(workspace, path):
    with pytest.raises(ValueError, match="outside"):
        mcp_server.scan_path(path)
    with pytest.raises(ValueError, match="outside"):
        mcp_server.scan_path(str(workspace.parent / "secret.py"))


def test_links_out_of_the_workspace_are_not_read(workspace):
    try:
        os.symlink(workspace.parent / "secret.py", workspace / "link.py")
    except OSError:
        pytest.skip("this account may not create symbolic links")
    out = mcp_server.scan_path(".")
    assert out["files_skipped"] == 1
    assert "link.py" not in str(out)
    with pytest.raises(ValueError, match="outside"):
        mcp_server.scan_path("link.py")


def test_fixes_are_never_run_or_called_verified_by_default(no_execution):
    out = mcp_server.verify_fix(PING, FIXED)
    assert out["status"] == "PASSED_STATIC_CHECKS" and "not attacked" in out["note"]
    assert mcp_server.verify_fix(PING, PING)["status"] == "REJECTED"
    assert mcp_server.verify_fix("x = 1\n", "x = 2\n")["status"] == "NOTHING_TO_VERIFY"
    fix = mcp_server.suggest_fix(PING)
    assert fix["status"] == "PASSED_STATIC_CHECKS"
    assert "shell=True" not in fix["fixed_code"]


def test_execution_always_uses_docker(monkeypatch):
    pytest.importorskip("mcp")
    monkeypatch.setenv("AIVERIFY_MCP_EXECUTE", "1")
    before = sandbox._mode
    try:
        mcp_server.create_server()
        assert sandbox.mode() == "docker"
    finally:
        sandbox.set_mode(before)


def test_over_the_protocol(workspace):
    pytest.importorskip("mcp")
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    params = StdioServerParameters(command=sys.executable, args=["-m", "aiverify.mcp_server"], cwd=root,
                                   env={**os.environ, "AIVERIFY_MCP_ROOT": str(workspace)})

    async def talk():
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = {t.name for t in (await session.list_tools()).tools}
                good = await session.call_tool("scan_code", {"code": PING})
                bad = await session.call_tool("scan_path", {"path": "../secret.py"})
                return tools, good, bad

    tools, good, bad = asyncio.run(asyncio.wait_for(talk(), 60))
    assert tools == {"scan_code", "scan_path", "suggest_fix", "verify_fix"}
    assert "CWE-78" in good.content[0].text
    assert "hunter2" not in str(bad) and "outside the workspace" in str(bad)
