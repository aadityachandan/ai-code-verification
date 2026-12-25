"""Runs a list of harness requests, each in its own Python process. Runs inside the sandbox.

stdin:  {"harness": "exploit_harness.py", "requests": [...], "timeout": 20, "jobs": 4, "flags": ["-I"]}
stdout: a JSON list with one {"out": str, "err": str, "timeout": bool} per request.
"""

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

if __name__ == "__main__":
    job = json.load(sys.stdin)
    harness = os.path.join(os.path.dirname(os.path.abspath(__file__)), job["harness"])

    def run(req):
        try:
            p = subprocess.run([sys.executable, *job["flags"], harness], input=json.dumps(req),
                               capture_output=True, text=True, timeout=job["timeout"])
            return {"out": p.stdout, "err": p.stderr[-2000:], "timeout": False}
        except subprocess.TimeoutExpired:
            return {"out": "", "err": "", "timeout": True}

    with ThreadPoolExecutor(max(1, job["jobs"])) as ex:
        print(json.dumps(list(ex.map(run, job["requests"]))))
