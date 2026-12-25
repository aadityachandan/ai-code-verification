import argparse
import fnmatch
import json
import os
import sys

from aiverify.analyzer.engine import detect_issues, detect_project
from aiverify.repair.repair_generator import RepairGenerator
from aiverify.repair.repair_loop import RepairAgent
from aiverify.triage.exploitability import CodeContext
from aiverify.triage.pipeline import triage_one
from aiverify.utils.sarif import to_sarif
from aiverify.utils.scorer import calculate_score

from aiverify import __version__  # noqa: F401  (re-exported)

DEFAULT_EXCLUDES = [".git", ".venv", "venv", "env", "__pycache__", "node_modules", "build",
                    "dist", ".tox", ".mypy_cache", ".pytest_cache", "site-packages"]


def _scored(issues, repair):
    out = []
    for issue in issues:
        fix_data = repair.generate_fix(issue)
        out.append({
            "issue": issue,
            "fix": fix_data["fix"],
            "severity": issue.get("severity", fix_data["severity"]),
            "confidence": issue.get("confidence", 50),
        })
    return out


# 🔷 Analyze single code block
def _triage(code, results, flow_edges, llm=None):
    """Attach exploitability + grounded explanation to each result and rank them."""
    ctx = CodeContext(code)
    for r in results:
        r.update(triage_one(code, r["issue"], ctx, flow_edges, llm))
    results.sort(key=lambda r: (-r["exploitability"]["score"], r["issue"].get("line", 0)))
    return results


def _confirm(code, results):
    """Replay attack payloads in the sandbox for each finding (runs the code, sinks neutralised)."""
    from aiverify.verifier.exploit import CONFIRMED, confirm
    verdicts = confirm(code, [r["issue"] for r in results])
    for r, v in zip(results, verdicts):
        r["exploit"] = v.to_dict()
        ex = r.get("exploitability")
        if ex and v.status == CONFIRMED:
            ex["label"] = "confirmed exploitable"
            ex["rationale"].append(f"Exploit replayed in sandbox: {v.evidence}")
    return results


def analyze_code(code, use_ai=True, max_ai_attempts=3, check_behaviour=True, agent=None,
                 repair=True, triage=False, explain_llm=None, confirm_exploits=False,
                 analysis=None):
    """Detect issues, then run the verified repair loop.

    Returns the same keys as before (issues, fixed_code, scores, ...) plus
    "repair": the full repair report (status, diff, every attempt and its
    verification stages). With triage=True every issue also gets an
    "exploitability" score/rationale and a cited "explanation", and issues are
    ranked by exploitability; explain_llm (prompt -> text) enables LLM wording.
    confirm_exploits=True replays attack payloads in the sandbox and adds an
    "exploit" verdict (CONFIRMED / CONDITIONAL / NOT_REPRODUCED / NOT_APPLICABLE).
    analysis: a precomputed detect_issues()-shaped result (e.g. from a cross-file
    project scan); computed from `code` when omitted.
    """
    if analysis is None:
        analysis = detect_issues(code)
    if analysis is None:
        return {"error": "Syntax Error in code"}

    issues = analysis["issues"]
    rules = RepairGenerator()
    results = _scored(issues, rules)
    if triage:
        _triage(code, results, analysis["flow_edges"], explain_llm)
    if confirm_exploits and results:
        _confirm(code, results)

    if not repair:
        return {"issues": results, "original_score": calculate_score(results),
                "flow_edges": analysis["flow_edges"]}

    # Execution-based checks (behaviour + exploit replay) are switched together.
    agent = agent or RepairAgent(use_ai=use_ai, max_ai_attempts=max_ai_attempts,
                                 check_behaviour=check_behaviour, check_exploit=check_behaviour)
    repair_result = agent.run(code, issues)

    # Re-analyse the final code for the "after" score
    fixed_analysis = detect_issues(repair_result.fixed_code) or {"issues": []}
    fixed_results = _scored(fixed_analysis["issues"], rules)

    best_report = repair_result.best.report if repair_result.best else None
    if best_report:
        syntax_msg = best_report.stage("syntax").message
        validation_msg = f"{repair_result.status}: " + best_report.stage("security").message
    elif not issues:
        syntax_msg, validation_msg = "Syntax is valid", "No issues found - nothing to repair"
    else:
        syntax_msg = "Original code kept"
        validation_msg = "REJECTED: no candidate patch passed verification"

    return {
        "issues": results,
        "fixed_code": repair_result.fixed_code,
        "syntax_check": syntax_msg,
        "validation": validation_msg,
        "original_score": calculate_score(results),
        "fixed_score": calculate_score(fixed_results),
        "flow_edges": analysis["flow_edges"],
        "repair": repair_result.to_dict(),
    }


def _excluded(rel_path, excludes):
    """Match globs against each component of a path *relative to the scanned root*, and
    against the whole relative path (so 'tests/*' and 'test_*' both work)."""
    rel = rel_path.replace(os.sep, "/")
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    return any(fnmatch.fnmatch(part, pat) for part in parts for pat in excludes) or \
        any(fnmatch.fnmatch(rel, pat) for pat in excludes)


def iter_python_files(paths, excludes=None):
    """Yield .py files from a mix of file and directory paths, skipping excluded dirs."""
    user = list(excludes or [])
    all_excludes = DEFAULT_EXCLUDES + user
    for path in paths:
        if os.path.isfile(path):
            # Files named explicitly (e.g. by pre-commit) only honour user excludes.
            if path.endswith(".py") and not _excluded(path, user):
                yield path
            continue
        for root, dirs, files in os.walk(path):
            rel_root = os.path.relpath(root, path)
            dirs[:] = sorted(d for d in dirs
                             if not _excluded(os.path.join(rel_root, d), all_excludes))
            for file in sorted(files):
                if file.endswith(".py") and not _excluded(os.path.join(rel_root, file),
                                                          all_excludes):
                    yield os.path.join(root, file)


def project_analyses(paths, excludes=None):
    """Cross-file analysis: every directory argument is analysed as one project, so
    taint flows through imports between its modules. Returns {file: analysis}."""
    out = {}
    for path in paths:
        if not os.path.isdir(path):
            continue
        files = {}
        for f in iter_python_files([path], excludes):
            try:
                files[f] = read_file(f)
            except UnicodeDecodeError:
                pass
        out.update(detect_project(files, path))
    return out


# 🔷 Scan entire folder
def scan_folder(folder_path, excludes=None, cross_file=True, **kwargs):
    pre = project_analyses([folder_path], excludes) if cross_file else {}
    return [(p, analyze_code(read_file(p), analysis=pre.get(p), **kwargs))
            for p in iter_python_files([folder_path], excludes)]


# 🔷 Read file
def read_file(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        return file.read()


def print_report(path, data):
    print(f"\n🔍 File: {path}\n")
    if "error" in data:
        print("Error:", data["error"])
        return

    print("🚨 Issues Detected:\n")
    for r in data["issues"]:
        i = r["issue"]
        cwe = f" {i['cwe']}" if i.get("cwe") else ""
        print(f"  [{r['severity']}] {i['type']}{cwe} (line {i.get('line', '?')}): {i['message']}")
        print(f"      Fix: {r['fix']}  |  Confidence: {r['confidence']}%")
        if r.get("exploit") and r["exploit"]["status"] != "NOT_APPLICABLE":
            print(f"      Exploit: {r['exploit']['status']}"
                  + (f" - {r['exploit']['evidence']}" if r["exploit"]["evidence"] else ""))
        ex = r.get("exploitability")
        if ex:
            print(f"      Exploitability: {ex['score']}/10 ({ex['label']})")
            for why in ex["rationale"][1:]:
                print(f"        - {why}")
            exp = r["explanation"]
            print(f"      Why it matters: {exp['text']}")
            for ref in exp["references"]:
                print(f"        [{ref['n']}] {ref['source']} - {ref['url']}")
    if not data["issues"]:
        print("  None")

    if "repair" not in data:
        print(f"\n📊 Score: {data['original_score']} /100")
        return
    rep = data["repair"]
    print("\n🛠️  Repair attempts:")
    for a in rep["attempts"]:
        if a["report"] is None:
            print(f"  #{a['number']} [{a['source']}] no patch ({a['error']})")
            continue
        stages = ", ".join(f"{s['name']}={s['status']}" for s in a["report"]["stages"])
        print(f"  #{a['number']} [{a['source']}] {a['report']['status']}  ({stages})")
    if rep["ai_error"]:
        print(f"  AI: {rep['ai_error']}")

    print(f"\n✅ Result: {rep['status']}")
    if rep["diff"]:
        print("\n" + rep["diff"])

    print(f"📊 Score: {data['original_score']} -> {data['fixed_score']} /100")


# 🔷 MAIN ENTRY
def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="aiverify", description="Detect, repair and verify security bugs in Python code.")
    parser.add_argument("paths", nargs="+", metavar="PATH", help="Python files or folders")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                        help="Skip files/dirs matching this glob (repeatable)")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="Only print files with findings")
    parser.add_argument("--no-ai", action="store_true", help="Only use rule-based repairs")
    parser.add_argument("--attempts", type=int, default=3, help="Max AI repair attempts")
    parser.add_argument("--no-behaviour", action="store_true",
                        help="Skip differential behaviour testing")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    parser.add_argument("--scan-only", action="store_true",
                        help="Only detect issues; skip the repair loop")
    parser.add_argument("--sarif", metavar="FILE",
                        help="Also write findings as SARIF 2.1.0 (for GitHub code scanning)")
    parser.add_argument("--fail-on", choices=["critical", "high", "medium", "never"],
                        default="never", help="Exit 1 if a finding at or above this severity exists")
    parser.add_argument("--triage", action="store_true",
                        help="Rank findings by exploitability and explain them with cited sources")
    parser.add_argument("--explain-ai", action="store_true",
                        help="With --triage: word explanations with Gemini (citations are checked)")
    parser.add_argument("--confirm", action="store_true",
                        help="Replay attack payloads in a sandbox to confirm findings. RUNS the "
                             "analysed code (dangerous calls are replaced by recorders)")
    parser.add_argument("--sandbox", choices=["process", "docker"], default=None,
                        help="Where checks that run the code do so: a separate process (default, "
                             "not a security boundary) or a locked-down Docker container "
                             "(use it for code you do not trust)")
    parser.add_argument("--baseline", metavar="GIT_REF",
                        help="Only report findings that are new since this git revision "
                             "(e.g. origin/main in a pull request)")
    parser.add_argument("--markdown", metavar="FILE",
                        help="Write a Markdown summary (findings + verified patches) for a PR comment")
    parser.add_argument("--no-cross-file", action="store_true",
                        help="Analyse each file on its own (no taint across imports)")
    parser.add_argument("--min-score", type=float, default=None, metavar="N",
                        help="Only report findings with exploitability >= N (0-10); implies --triage")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # emoji-safe on Windows consoles

    triage = args.triage or args.explain_ai or args.min_score is not None
    llm = None
    if args.explain_ai:
        from aiverify.repair.ai_repair import gemini_text_llm
        llm = gemini_text_llm()
        if llm is None:
            print("aiverify: --explain-ai needs GEMINI_API_KEY; using cited extractive "
                  "explanations", file=sys.stderr)
    kwargs = dict(use_ai=not args.no_ai, max_ai_attempts=args.attempts,
                  check_behaviour=not args.no_behaviour, repair=not args.scan_only,
                  triage=triage, explain_llm=llm, confirm_exploits=args.confirm)

    from aiverify.verifier import sandbox
    try:
        if args.sandbox:
            sandbox.set_mode(args.sandbox)
        if sandbox.mode() == "docker" and (args.confirm or not args.scan_only):
            sandbox.ensure_image()  # fail now, not halfway through the scan
    except sandbox.SandboxError as e:
        print(f"aiverify: {e}", file=sys.stderr)
        return 2

    missing = [p for p in args.paths if not os.path.exists(p)]
    if missing:
        print(f"aiverify: no such file or directory: {', '.join(missing)}", file=sys.stderr)
        return 2

    pre = {} if args.no_cross_file else project_analyses(args.paths, args.exclude)
    results = []
    for path in iter_python_files(args.paths, args.exclude):
        try:
            results.append((path, analyze_code(read_file(path), analysis=pre.get(path), **kwargs)))
        except UnicodeDecodeError:
            results.append((path, {"error": "File is not valid UTF-8"}))

    if args.min_score is not None:
        for _, d in results:
            if "issues" in d:
                d["issues"] = [r for r in d["issues"]
                               if r["exploitability"]["score"] >= args.min_score]

    if args.baseline:
        from aiverify.utils.baseline import keep_new
        dropped = keep_new(results, args.baseline)
        if not args.json:
            print(f"aiverify: {dropped} finding(s) already present at {args.baseline} hidden",
                  file=sys.stderr)

    if args.markdown:
        from aiverify.utils.baseline import markdown_summary
        with open(args.markdown, "w", encoding="utf-8") as f:
            f.write(markdown_summary(results, os.getcwd()))

    if args.sarif:
        # URIs relative to the working directory (the repo root in CI), as GitHub expects
        with open(args.sarif, "w", encoding="utf-8") as f:
            json.dump(to_sarif(results, os.getcwd()), f, indent=2)

    if args.json:
        print(json.dumps({p: d for p, d in results}, indent=2, default=str))
    else:
        for p, d in results:
            if args.quiet and not d.get("issues") and "error" not in d:
                continue
            print_report(p, d)
        total = sum(len(d.get("issues", [])) for _, d in results)
        print(f"\n{len(results)} file(s) scanned, {total} finding(s).")

    order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    if args.fail_on != "never":
        threshold = order.index(args.fail_on.upper())
        if any(order.index(r["severity"]) >= threshold
               for _, d in results for r in d.get("issues", []) if r["severity"] in order):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
