"""aiverify's checker as a fast service in a locked container: thousands of verdicts, for training.

check([(original, patched), ...]) -> [bool, ...]        patched=None asks: is `original` reported at all?

One process per CPU stays alive in the container and replays attacks inside itself instead of
starting a process for each. That is safe here because the container has no network and no rights.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
IMAGE = "aiverify-training:1"
DOCKERFILE = 'FROM python:3.12-slim\nRUN pip install --no-cache-dir "hypothesis>=6,<7" pyyaml "z3-solver>=4.12" flask requests\n'
LIMIT = 25


def verdict(pair):
    import signal

    from aiverify.analyzer.engine import detect_issues
    from aiverify.verifier import sandbox
    from aiverify.verifier.patch_verifier import VERIFIED, PatchVerifier
    sandbox.mode = lambda: "page"
    original, patched = pair

    def late(*_):
        raise TimeoutError
    signal.signal(signal.SIGALRM, late)
    signal.alarm(LIMIT)
    try:
        issues = detect_issues(original)["issues"]
        targets = [i for i in issues if i.get("cwe") and i.get("taint") != "clean"]
        if patched is None or not targets:
            i = targets[0] if targets else None
            return f"line {i['line']}: {i['type']}, {i['message']}" if i else None
        return PatchVerifier().verify(original, patched, issues, targets=targets, check_behaviour=False, check_exploit=True).status == VERIFIED
    except BaseException:  # noqa: BLE001 - whatever the program does, it is not a verified fix
        return False
    finally:
        signal.alarm(0)


def serve() -> None:
    import multiprocessing
    sys.path.insert(0, "/repo")
    pairs = json.load(sys.stdin)
    with multiprocessing.Pool(int(sys.argv[2]), maxtasksperchild=40) as pool:
        print("\n@@" + json.dumps(pool.map(verdict, pairs, chunksize=2)))


def check(pairs, workers: int = 6) -> list:
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "Dockerfile"), "w", encoding="utf-8", newline="\n") as f:
                f.write(DOCKERFILE)
            subprocess.run(["docker", "build", "-q", "-t", IMAGE, folder], check=True, capture_output=True)
    mount = ["-v", f"{os.path.join(ROOT, 'aiverify')}:/repo/aiverify:ro", "-v", f"{os.path.abspath(__file__)}:/checker.py:ro"]
    run = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
                          "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "256", "--memory", "2g",
                          "--user", "65534:65534", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "HOME=/tmp", "-w", "/tmp", *mount, IMAGE,
                          "python", "/checker.py", "serve", str(workers)],
                         input=json.dumps(pairs), capture_output=True, text=True, encoding="utf-8")
    if "@@" not in run.stdout:
        raise RuntimeError(run.stderr[-800:])
    return json.loads(run.stdout.rsplit("@@", 1)[1])


if __name__ == "__main__":
    if sys.argv[1:2] == ["serve"]:
        serve()
