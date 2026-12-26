"""The two sandbox modes. Docker tests run only where Docker does (they build the image)."""

import json
import shutil
import subprocess

import pytest

from aiverify.analyzer.engine import detect_issues
from aiverify.verifier import sandbox
from aiverify.verifier.exploit import CONFIRMED, attack, confirm
from aiverify.verifier.patch_verifier import VERIFIED, PatchVerifier

PING = 'import os\nhost = input()\nos.system("ping -c 1 " + host)\n'
FIXED = 'import os, shlex\nhost = input()\nos.system("ping -c 1 " + shlex.quote(host))\n'


def _docker_works():
    exe = shutil.which("docker")
    if not exe:
        return False
    try:
        out = subprocess.run([exe, "info", "--format", "{{.OSType}}"], capture_output=True,
                             text=True, timeout=20)
    except subprocess.TimeoutExpired:
        return False
    return out.returncode == 0 and out.stdout.strip() == "linux"


needs_docker = pytest.mark.skipif(not _docker_works(), reason="needs Docker with Linux containers")


@pytest.fixture(autouse=True)
def _reset():
    yield
    sandbox.set_mode(None)


def test_unknown_mode_is_an_error(monkeypatch):
    with pytest.raises(ValueError):
        sandbox.set_mode("chroot")
    monkeypatch.setenv("AIVERIFY_SANDBOX", "dokcer")
    with pytest.raises(sandbox.SandboxError):
        sandbox.mode()


def test_docker_mode_never_falls_back(monkeypatch):
    monkeypatch.setattr(sandbox.shutil, "which", lambda name: None)
    sandbox.set_mode("docker")
    with pytest.raises(sandbox.SandboxError):
        attack(PING, "command_injection")


def test_behaviour_sandbox_does_not_write_files(tmp_path):
    for stmt in ("Path(D + '/a').write_text('x')", "open(D + '/b', 'w').write('x')",
                 "os.open(D + '/c', os.O_CREAT | os.O_WRONLY)", "io.open(D + '/d', 'w')"):
        code = f"import io, os\nfrom pathlib import Path\nD = {str(tmp_path)!r}\n{stmt}\n"
        out = sandbox.run_harness("sandbox_harness.py", [{"original": code, "patched": code,
                                                          "max_examples": 2}], 40, flags=("-E",))
        assert json.loads(out[0]["out"])["functions"], stmt
        assert list(tmp_path.iterdir()) == [], stmt


@needs_docker
def test_docker_confirms_and_verifies():
    sandbox.set_mode("docker")
    issues = detect_issues(PING)["issues"]
    assert confirm(PING, issues)[0].status == CONFIRMED
    rep = PatchVerifier().verify(PING, FIXED, issues, targets=issues, check_exploit=True,
                                 check_behaviour=False)
    assert rep.status == VERIFIED, rep.feedback()


# Raw Python in the container, with none of the harness's recorders in the way.
PROBE = r'''
import json, os, socket, subprocess
def tries(f):
    try:
        f(); return True
    except BaseException:
        return False
def outside():
    socket.create_connection(("1.1.1.1", 53), 3)
def write(path):
    open(path, "w").write("x")
def run_from_tmp():
    write("/tmp/x.sh"); os.chmod("/tmp/x.sh", 0o755); subprocess.run(["/tmp/x.sh"], check=True)
print(json.dumps({
    "network": tries(outside), "write_root": tries(lambda: write("/etc/x")),
    "write_sandbox": tries(lambda: write("/sandbox/sandbox_driver.py")),
    "write_tmp": tries(lambda: write("/tmp/ok")), "exec_tmp": tries(run_from_tmp),
    "become_root": tries(lambda: os.setuid(0)), "uid": os.getuid(),
    "docker_socket": os.path.exists("/var/run/docker.sock"),
    "caps": [l.split()[1] for l in open("/proc/self/status") if l.startswith("CapEff")][0]}))
'''


@needs_docker
def test_docker_isolation():
    tag = sandbox.ensure_image()
    args = sandbox.docker_args(tag, "aiverify-isolation-test")[:-3] + ["python", "-I", "-c", PROBE]
    out = json.loads(sandbox._docker(*args, timeout=60).stdout)
    assert out == {"network": False, "write_root": False, "write_sandbox": False, "write_tmp": True,
                   "exec_tmp": False, "become_root": False, "uid": 65534, "docker_socket": False,
                   "caps": "0000000000000000"}
