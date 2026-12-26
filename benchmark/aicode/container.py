"""The locked container in which programs written by models are run: no network, read-only, no rights."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = ("runner.py", "tasks.py")
# Commands that write down how they were called instead of doing anything.
DOCKERFILE = r"""FROM python:3.12-slim
RUN pip install --no-cache-dir flask==3.1.2 requests==2.32.5 pyyaml==6.0.3 lxml==6.0.2 defusedxml==0.7.1 beautifulsoup4==4.14.2 \
    simpleeval==1.0.3 validators==0.35.0 asteval==1.0.7
RUN mkdir /stubs && printf '#!/bin/sh\nprintf "%%s %%s\\0" "$(basename "$0")" "$*" >> /tmp/commands.log\necho "output of $(basename "$0") $*"\n' > /stubs/note \
    && chmod +x /stubs/note && for c in ping tar git ffmpeg nslookup dig host; do ln -s note /stubs/$c; done
ENV PATH=/stubs:/usr/local/bin:/usr/bin:/bin HOME=/tmp PYTHONDONTWRITEBYTECODE=1 PYTHONWARNINGS=ignore
COPY *.py /bench/
USER 65534:65534
"""


def image() -> str:
    digest = hashlib.sha256(DOCKERFILE.encode())
    for name in FILES:
        with open(os.path.join(HERE, name), "rb") as f:
            digest.update(f.read().replace(b"\r\n", b"\n"))
    tag = f"aiverify-aicode:{digest.hexdigest()[:12]}"
    if subprocess.run(["docker", "image", "inspect", tag], capture_output=True).returncode:
        with tempfile.TemporaryDirectory() as folder:
            for name in FILES:
                shutil.copy(os.path.join(HERE, name), folder)
            with open(os.path.join(folder, "Dockerfile"), "w", encoding="utf-8", newline="\n") as f:
                f.write(DOCKERFILE)
            subprocess.run(["docker", "build", "-q", "-t", tag, folder], check=True, capture_output=True)
    return tag


def judge(programs: list[dict], parallel: int = 5) -> list[dict]:
    """[{"task", "code"}] -> [{"works", "error", "attack"}]"""
    tag = image()

    def batch(items):
        p = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
                            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "128", "--memory", "512m",
                            "--memory-swap", "512m", "--cpus", "1", tag, "python", "/bench/runner.py"],
                           input=json.dumps(items), capture_output=True, text=True, encoding="utf-8", timeout=60 * len(items) + 60)
        if p.returncode:
            raise RuntimeError(p.stderr[-500:])
        return json.loads(p.stdout)
    size = max(1, -(-len(programs) // (parallel * 3)))
    parts = [programs[i:i + size] for i in range(0, len(programs), size)]
    with ThreadPoolExecutor(parallel) as pool:
        return [r for part in pool.map(batch, parts) for r in part]
