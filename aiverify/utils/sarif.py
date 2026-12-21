"""SARIF 2.1.0 export, so findings show up in GitHub code scanning."""

from __future__ import annotations

import os

TOOL_NAME = "ai-code-verification"
TOOL_URI = "https://github.com/aadityachandan/ai-code-verification"

_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
# GitHub uses properties.security-severity (0-10) to rank alerts.
_SECURITY_SEVERITY = {"CRITICAL": "9.5", "HIGH": "7.5", "MEDIUM": "5.0", "LOW": "2.0"}


def _uri(path: str, base: str) -> str:
    try:
        rel = os.path.relpath(path, base)
    except ValueError:  # different drive on Windows
        rel = path
    return rel.replace(os.sep, "/")


def to_sarif(results: list[tuple[str, dict]], base_dir: str = ".") -> dict:
    """results: [(file_path, analyze_code() output), ...]"""
    rules: dict[str, dict] = {}
    sarif_results = []

    for path, data in results:
        for entry in data.get("issues", []):
            issue = entry["issue"]
            kind = issue["type"]
            severity = entry.get("severity", issue.get("severity", "MEDIUM"))
            cwe = issue.get("cwe")
            if kind not in rules:
                tags = ["security"] if cwe and severity in ("CRITICAL", "HIGH") else ["correctness"]
                if cwe:
                    tags.append(f"external/cwe/{cwe.lower()}")
                rules[kind] = {
                    "id": kind,
                    "name": kind,
                    "shortDescription": {"text": issue.get("message", kind)},
                    "help": {"text": entry.get("fix", "")},
                    "properties": {"tags": tags,
                                   "security-severity": _SECURITY_SEVERITY.get(severity, "5.0")},
                }
            text = f"{issue.get('message', kind)} ({cwe})" if cwe else issue.get("message", kind)
            props = {"confidence": entry.get("confidence")}
            ex = entry.get("exploitability")
            extra = {}
            if ex:
                text += f". Exploitability {ex['score']}/10 ({ex['label']})"
                if ex.get("attack_path"):
                    text += ": " + " -> ".join(ex["attack_path"])
                props.update({"exploitability": ex["score"], "exploitabilityLabel": ex["label"],
                              "rationale": ex["rationale"]})
                extra["rank"] = round(ex["score"] * 10, 1)  # SARIF rank is 0-100
            exploit = entry.get("exploit")
            if exploit and exploit["status"] in ("CONFIRMED", "CONDITIONAL"):
                text += f". Exploit {exploit['status'].lower()}: {exploit['evidence']}"
                props["exploit"] = exploit["status"]
            if entry.get("explanation"):
                props["references"] = [r["url"] for r in entry["explanation"]["references"]]
            sarif_results.append({
                "ruleId": kind,
                "level": _LEVEL.get(severity, "warning"),
                "message": {"text": text},
                **extra,
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": _uri(path, base_dir)},
                    "region": {"startLine": max(1, int(issue.get("line") or 1))},
                }}],
                "properties": props,
            })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": TOOL_NAME, "informationUri": TOOL_URI,
                                "rules": list(rules.values())}},
            "results": sarif_results,
        }],
    }
