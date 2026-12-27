"""Scan twelve projects that were never used while changing the scanner. Rules: benchmark/FRESH.md.

    python -m benchmark.fresh_projects DIR --save FILE

DIR holds the clones, FILE receives every finding. To score another version of the scanner, put its folder
first in PYTHONPATH. The projects are parsed, never run.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor

PROJECTS = {
    "paperless-ngx/paperless-ngx": "6854022b0fc035d05dac984381e0da3dd88c52bf",
    "jumpserver/jumpserver": "70e8702c8feab81c9d36d74f7547d72ba54155b8",
    "netbox-community/netbox": "d0ccb7fe26ce1ce9397ea8c2a02857287a751dd1",
    "wagtail/wagtail": "3578701d17427a0b19f4c676fe7019162434cf52",
    "plotly/dash": "c9219b6d974ce070eddf738cab3c347a68dabd3b",
    "coleifer/peewee": "c3c6366a2bd0e91254ef8735701dbb107347bb37",
    "simple-login/app": "3e41a9683227ba38d3cce45f83a27fa9b7ecab6e",
    "CTFd/CTFd": "177ba66725994b20b470f11370f35f1454a64427",
    "fastapi/fastapi": "a2041abbd9a840b67d3e0567852ac548303bbdde",
    "headroomlabs-ai/headroom": "3249bb0de80f23eec91e6c68a50ac537c7b05844",
    "Evil0ctal/Douyin_TikTok_Download_API": "e3d6e2184d7d741772b512abaf0c0208d1af445c",
    "QuentinFuxa/WhisperLiveKit": "7c517523237f42579e32f8df501aae46bce74dcc",
}
EXCLUDE = ["test*", "tests"]


def python_files(path: str) -> dict[str, str]:
    files = {}
    for folder, folders, names in os.walk(path):
        folders[:] = [d for d in folders if d != ".git" and not any(fnmatch.fnmatch(d, e) for e in EXCLUDE)]
        for name in names:
            if name.endswith(".py") and not any(fnmatch.fnmatch(name, e) for e in EXCLUDE):
                full = os.path.join(folder, name)
                try:
                    with open(full, encoding="utf-8") as f:
                        files[full] = f.read()
                except (UnicodeDecodeError, OSError):
                    pass
    return files


def scan(job):
    from aiverify.analyzer.engine import detect_project
    repo, path = job
    files = python_files(path)
    start = time.perf_counter()
    found = [{**{k: i.get(k) for k in ("type", "line", "severity", "message", "sources", "sink", "taint")},
              "repo": repo, "path": os.path.relpath(name, path).replace(os.sep, "/")}
             for name, result in detect_project(files, path).items() if result for i in result["issues"]]
    return {"repo": repo, "files": len(files), "lines": sum(c.count("\n") for c in files.values()),
            "seconds": round(time.perf_counter() - start, 1), "findings": found}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("dir")
    ap.add_argument("--save", required=True)
    args = ap.parse_args(argv)
    jobs = [(repo, os.path.join(args.dir, repo.replace("/", "__"))) for repo in PROJECTS]
    missing = [repo for repo, path in jobs if not os.path.isdir(path)]
    if missing:
        sys.exit(f"clone these at the commits above first: {', '.join(missing)}")
    with ProcessPoolExecutor(3) as ex:
        rows = list(ex.map(scan, jobs))
    with open(args.save, "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=1)
    for r in rows:
        n = Counter(i["severity"] for i in r["findings"])
        print(f"{r['repo']:45} {r['files']:5} files {r['lines']:8,} lines {r['seconds']:6} s  {dict(n)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
