"""Where analysed code runs when a check has to execute it.

  process  (default) a separate Python process in a temporary folder. Dangerous calls are
           replaced by recorders, but it is NOT a security boundary against hostile code.
  docker   a throwaway container: no network, read-only file system, no capabilities,
           unprivileged user, and memory, CPU and process limits. Use it for code you do not trust.
  page     inside a web page, where Python is compiled to WebAssembly and cannot start processes
           (see aiverify/browser.py). The browser's own sandbox is the boundary. Not available elsewhere.

Selected with AIVERIFY_SANDBOX, `aiverify --sandbox docker`, or set_mode(). Docker mode never
falls back to the weaker one: if Docker is unavailable the check fails with SandboxError.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import uuid
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = ("sandbox_driver.py", "sandbox_harness.py", "exploit_harness.py")
MODES = ("process", "docker")
DOCKERFILE = """\
FROM python:3.12-slim
RUN pip install --no-cache-dir "hypothesis>=6,<7" pyyaml
COPY *.py /sandbox/
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1 PYTHONHASHSEED=0 HYPOTHESIS_STORAGE_DIRECTORY=/opt/hypothesis
RUN python -c "from hypothesis import strategies as s; s.text().validate(); s.characters().example()" \\
    && chmod -R a+rX /opt/hypothesis /sandbox
USER 65534:65534
WORKDIR /tmp
"""
_mode: str | None = None


class SandboxError(RuntimeError):
    """The requested sandbox is not available."""


def set_mode(mode: str | None) -> None:
    global _mode
    if mode is not None and mode not in MODES:
        raise ValueError(f"unknown sandbox {mode!r}; choose from {', '.join(MODES)}")
    _mode = mode


def mode() -> str:
    if sys.platform == "emscripten":
        return "page"
    m = _mode or os.getenv("AIVERIFY_SANDBOX", "process").strip().lower() or "process"
    if m not in MODES:
        raise SandboxError(f"AIVERIFY_SANDBOX={m!r} is not one of {', '.join(MODES)}")
    return m


def _docker(*args, **kw):
    exe = shutil.which("docker")
    if not exe:
        raise SandboxError("Docker is not installed")
    return subprocess.run([exe, *args], capture_output=True, text=True, encoding="utf-8",
                          errors="replace", **kw)


def image_tag() -> str:
    h = hashlib.sha256(DOCKERFILE.encode())
    for f in FILES:
        with open(os.path.join(HERE, f), "rb") as fh:
            h.update(fh.read().replace(b"\r\n", b"\n"))
    return f"aiverify-sandbox:{h.hexdigest()[:12]}"


def ensure_image() -> str:
    """Build the sandbox image once per version of the harness files."""
    tag = image_tag()
    if _docker("image", "inspect", tag).returncode == 0:
        return tag
    with tempfile.TemporaryDirectory() as ctx:
        for f in FILES:
            shutil.copy(os.path.join(HERE, f), ctx)
        with open(os.path.join(ctx, "Dockerfile"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(DOCKERFILE)
        out = _docker("build", "-q", "-t", tag, ctx, timeout=600)
    if out.returncode:
        raise SandboxError(f"could not prepare the Docker sandbox: {out.stderr.strip()[-300:]}")
    return tag


def docker_args(tag: str, name: str) -> list[str]:
    return ["run", "--rm", "-i", "--name", name, "--network", "none", "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--pids-limit", "128", "--memory", "768m",
            "--memory-swap", "768m", "--cpus", "2", "--user", "65534:65534",
            tag, "python", "-I", "/sandbox/sandbox_driver.py"]


def _run_processes(harness, requests, timeout, flags, env, jobs) -> list[dict]:
    """One Python process per request, all in a temporary folder with a minimal environment."""
    base = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "TEMP", "TMP") if k in os.environ}
    base.update(PYTHONHASHSEED="0", PYTHONDONTWRITEBYTECODE="1", **(env or {}))

    with tempfile.TemporaryDirectory() as tmp:
        def run(req):
            try:
                p = subprocess.run([sys.executable, *flags, os.path.join(HERE, harness)], input=json.dumps(req),
                                   capture_output=True, text=True, cwd=tmp, env=base, timeout=timeout)
                return {"out": p.stdout, "err": p.stderr[-2000:], "timeout": False}
            except subprocess.TimeoutExpired:
                return {"out": "", "err": "", "timeout": True}
        with ThreadPoolExecutor(jobs) as ex:
            return list(ex.map(run, requests))


def _run_in_page(harness, requests) -> list[dict]:
    """The harness in this interpreter. It replaces functions such as open() and os.system(), so
    afterwards every module gets its old contents back."""
    import pathlib
    with open(os.path.join(HERE, harness), encoding="utf-8") as f:
        program = compile(f.read(), harness, "exec")
    results, methods = [], dict(vars(pathlib.Path))
    for request in requests:
        modules = dict(sys.modules)
        contents = {n: dict(vars(m)) for n, m in modules.items() if isinstance(m, types.ModuleType)}
        streams = sys.stdin, sys.stdout, sys.stderr
        lists = [(x, list(x)) for x in (sys.argv, sys.meta_path, sys.path)]
        out, error = io.StringIO(), ""
        try:
            sys.stdin, sys.stdout = io.StringIO(json.dumps(request)), out
            exec(program, {"__name__": "__main__", "__file__": harness})
        except BaseException as e:  # noqa: BLE001 - reported like the error output of a process
            error = f"{type(e).__name__}: {e}"
        finally:
            for name, before in contents.items():
                now = vars(modules[name])
                for key in [k for k in now if k not in before]:
                    del now[key]
                now.update(before)
            for name, value in list(vars(pathlib.Path).items()):
                if name not in methods:
                    delattr(pathlib.Path, name)  # inherited before
                elif methods[name] is not value:
                    setattr(pathlib.Path, name, methods[name])
            for name in [n for n in sys.modules if n not in modules]:
                del sys.modules[name]
            sys.modules.update(modules)
            sys.stdin, sys.stdout, sys.stderr = streams
            for x, before in lists:
                x[:] = before
        results.append({"out": out.getvalue(), "err": error, "timeout": False})
    return results


def run_harness(harness: str, requests: list[dict], timeout: float, flags=("-E", "-I"),
                env: dict | None = None, jobs: int = 6) -> list[dict]:
    """Run each request through `harness` in the selected sandbox, in order."""
    if not requests:
        return []
    if mode() == "page":
        return _run_in_page(harness, requests)
    if mode() != "docker":
        return _run_processes(harness, requests, timeout, flags, env, jobs)
    jobs = min(jobs, 2)
    job = json.dumps({"harness": harness, "requests": requests, "timeout": timeout, "jobs": jobs,
                      "flags": [f for f in flags if f != "-E"]})
    # Upper bound if every request times out, plus start-up.
    limit = timeout * (len(requests) // jobs + 1) + 30
    tag, name = ensure_image(), f"aiverify-{uuid.uuid4().hex[:12]}"
    try:
        proc = _docker(*docker_args(tag, name), input=job, timeout=limit)
    except subprocess.TimeoutExpired:
        _docker("kill", name)
        return [{"out": "", "err": "", "timeout": True}] * len(requests)
    if proc.returncode and not proc.stdout.strip():
        raise SandboxError(f"Docker sandbox failed: {proc.stderr.strip()[-300:]}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return [{"out": "", "err": (proc.stderr or "no output")[-300:], "timeout": False}] * len(requests)
