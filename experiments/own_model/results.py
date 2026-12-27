"""Scores the exam answers with aiverify's full checker, behaviour tests included, next to the rules.

    python experiments/own_model/results.py folder-with-exam-files      (or --show)

Every answer runs in the locked training container; those to programs written by AI models are also
put through the real tests and attacks of benchmark/aicode. Writes experiments/own_model/results.json.
"""

from __future__ import annotations

import glob
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
STAGES = ("base", "first", "second")


def full(job):
    """In the container. patch=None: let the rules write it. -> [status, patch, failed stages]"""
    from aiverify.analyzer.engine import detect_issues
    from aiverify.repair.patch import rule_patch
    from aiverify.verifier.patch_verifier import PatchVerifier
    code, patch = job
    issues = detect_issues(code)["issues"]
    if not issues:
        return ["NOT_DETECTED", None, []]
    if patch is None:
        patch = rule_patch(code, issues).code
        if patch.strip() == code.strip():
            return ["REJECTED", None, ["no rule"]]
    report = PatchVerifier().verify(code, patch, issues, check_exploit=True)
    return [report.status, patch, [f"{s.name}: {s.status}: {s.message[:160]}" for s in report.stages if s.status in ("fail", "warn")]]


def serve() -> None:
    import multiprocessing
    sys.path.insert(0, "/repo")
    jobs = json.load(sys.stdin)
    with multiprocessing.Pool(6, maxtasksperchild=20) as pool:
        print("\n@@" + json.dumps(pool.map(full, jobs, chunksize=1)))


def check_fully(jobs: list) -> list:
    sys.path.insert(0, HERE)
    from checker import IMAGE, check
    check([("x = 1", None)])  # builds the image if needed
    run = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=256m",
                          "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "512", "--memory", "3g",
                          "--user", "65534:65534", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "HOME=/tmp", "-w", "/tmp",
                          "-v", f"{os.path.join(ROOT, 'aiverify')}:/repo/aiverify:ro", "-v", f"{os.path.abspath(__file__)}:/results.py:ro",
                          IMAGE, "python", "/results.py", "--serve"], input=json.dumps(jobs), capture_output=True, text=True, encoding="utf-8")
    if "@@" not in run.stdout:
        raise RuntimeError(run.stderr[-1500:])
    return json.loads(run.stdout.rsplit("@@", 1)[1])


def accepted(answer) -> bool:
    return answer.get("status") == "VERIFIED"


def works(answer) -> bool:
    """Passed the checker, does its job in the real tests and resists the real attacks."""
    return accepted(answer) and answer["truth"]["works"] and not answer["truth"]["attack"]


def show(programs) -> None:
    for name, good in (("benchmark", accepted), ("aicode", works)):
        rows = [p["answers"] for p in programs.values() if p["set"] == name]
        by_rules = [good(a["rules"][0]) for a in rows]
        print(f"{name}: {len(rows)} programs, rules {sum(by_rules)}")
        for who in STAGES:
            tries = [[good(x) for x in a.get(who, [])] for a in rows]
            print(f"  {who:7} first answer {sum(t[:1] == [True] for t in tries):3}   any of four {sum(map(any, tries)):3}   "
                  f"with the rules {sum(r or any(t) for r, t in zip(by_rules, tries)):3}")


def main() -> None:
    folder = sys.argv[1]
    sys.path.insert(0, ROOT)
    from benchmark.aicode.container import judge
    programs = {}
    for name in STAGES:
        for path in sorted(glob.glob(os.path.join(folder, "**", f"exam-{name}-*.json"), recursive=True)):
            with open(path, encoding="utf-8") as f:
                for i in json.load(f)["items"]:
                    p = programs.setdefault(i["id"], {"set": i["set"], "task": i.get("task"), "code": i["code"], "answers": {"rules": [{"patch": None}]}})
                    p["answers"][name] = [{"patch": x} for x in i["fixes"]]
    todo = [(p, a, who) for p in programs.values() for who, answers in p["answers"].items() for a in answers if who == "rules" or a["patch"]]
    unique = {(p["code"], a["patch"]): None for p, a, _ in todo}
    print(len(todo), "answers,", len(unique), "different ones", flush=True)
    for key, verdict in zip(list(unique), check_fully([list(k) for k in unique])):
        unique[key] = verdict
    for p, a, _ in todo:
        a["status"], a["patch"], a["why"] = unique[p["code"], a["patch"]]
    real = [(p, a) for p, a, _ in todo if p["set"] == "aicode" and a["patch"]]
    for (_, a), truth in zip(real, judge([{"task": p["task"], "code": a["patch"]} for p, a in real], parallel=3)):
        a["truth"] = truth
    for p in programs.values():
        del p["code"]  # it is in benchmark/
    with open(os.path.join(HERE, "results.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(programs, f, indent=0)
    show(programs)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--serve"]:
        serve()
    elif sys.argv[1:2] == ["--show"]:
        with open(os.path.join(HERE, "results.json"), encoding="utf-8") as f:
            show(json.load(f))
    else:
        main()
