"""What normal Python answers for every labelled example: a scan of all, a proof and a fix of some."""

import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from aiverify import browser  # noqa: E402
from aiverify.detectors import proof  # noqa: E402

proof.AVAILABLE = False  # there is no Z3 in the page
out = []
for n, path in enumerate(sorted(glob.glob(os.path.join(ROOT, "benchmark", "cases", "*", "*.py")))):
    with open(path, encoding="utf-8") as f:
        code = f.read()
    findings = json.loads(browser.scan(code))
    calls = [["scan", [], findings]]
    provable = [i for i, f in enumerate(findings["findings"]) if f["provable"]]
    if provable and n % 6 == 0:
        calls += [[name, provable[:1], json.loads(getattr(browser, name)(code, provable[0]))] for name in ("prove", "fix")]
    out.append({"file": os.path.relpath(path, ROOT).replace(os.sep, "/"), "code": code, "calls": calls})
json.dump(out, sys.stdout)
