import argparse
import json
import os
import sys

from analyzer.engine import detect_issues
from repair.repair_generator import RepairGenerator
from repair.repair_loop import RepairAgent
from utils.sarif import to_sarif
from utils.scorer import calculate_score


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
def analyze_code(code, use_ai=True, max_ai_attempts=3, check_behaviour=True, agent=None,
                 repair=True):
    """Detect issues, then run the verified repair loop.

    Returns the same keys as before (issues, fixed_code, scores, ...) plus
    "repair": the full repair report (status, diff, every attempt and its
    verification stages).
    """
    analysis = detect_issues(code)
    if analysis is None:
        return {"error": "Syntax Error in code"}

    issues = analysis["issues"]
    rules = RepairGenerator()
    results = _scored(issues, rules)

    if not repair:
        return {"issues": results, "original_score": calculate_score(results),
                "flow_edges": analysis["flow_edges"]}

    agent = agent or RepairAgent(use_ai=use_ai, max_ai_attempts=max_ai_attempts,
                                 check_behaviour=check_behaviour)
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


# 🔷 Scan entire folder
def scan_folder(folder_path, **kwargs):
    results = []
    for root, dirs, files in os.walk(folder_path):
        for file in files:
            if file.endswith(".py"):
                file_path = os.path.join(root, file)
                results.append((file_path, analyze_code(read_file(file_path), **kwargs)))
    return results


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
    parser = argparse.ArgumentParser(description="Detect, repair and verify Python code.")
    parser.add_argument("path", help="Python file or folder")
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
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # emoji-safe on Windows consoles

    kwargs = dict(use_ai=not args.no_ai, max_ai_attempts=args.attempts,
                  check_behaviour=not args.no_behaviour, repair=not args.scan_only)

    if os.path.isfile(args.path):
        results = [(args.path, analyze_code(read_file(args.path), **kwargs))]
    elif os.path.isdir(args.path):
        results = scan_folder(args.path, **kwargs)
    else:
        print("Invalid path")
        return 1

    if args.sarif:
        # URIs relative to the working directory (the repo root in CI), as GitHub expects
        with open(args.sarif, "w", encoding="utf-8") as f:
            json.dump(to_sarif(results, os.getcwd()), f, indent=2)

    if args.json:
        print(json.dumps({p: d for p, d in results}, indent=2, default=str))
    else:
        for p, d in results:
            print_report(p, d)

    order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    if args.fail_on != "never":
        threshold = order.index(args.fail_on.upper())
        if any(order.index(r["severity"]) >= threshold
               for _, d in results for r in d.get("issues", []) if r["severity"] in order):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
