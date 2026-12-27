"""How findings and flow-graph edges are recorded, and where a value came from."""

from __future__ import annotations

import ast

from aiverify.detectors.ai_sources import MODEL_OUTPUT, owasp_llm
from aiverify.detectors.taint.knowledge import CWE, LOCAL_IS_NORMAL, LOCAL_SOURCE, NOT_AN_ENTRY, OPERATOR_SOURCE, TAINTED, UNKNOWN
from aiverify.detectors.taint.syntax import dotted, walk
from aiverify.utils.scorer import compute_confidence

RISKY_ANYWAY = {"os.system()": "OSCommand", "os.popen()": "OSCommand", "eval()": "EvalUsage", "exec()": "ExecUsage"}


class Reporting:
    def _add_issue(self, kind, node, message, severity, value_depth=1, **extra):
        key = (kind, node.lineno)
        if key in self._seen_issues:
            self._seen_issues[key].append(node)  # the same finding for another call on the line
            return
        self._seen_issues[key] = [node]
        self.issues.append({
            "type": kind,
            "line": node.lineno,
            "message": message,
            "severity": severity,
            "confidence": compute_confidence(kind, value_depth),
            "cwe": CWE.get(kind),
            **extra,
        })

    def _sink(self, node, value, confirmed, risk, what, always_risky=False, label=None,
              report_unknown=True, risk_severity="HIGH", risk_message=None):
        """Report a sink according to the lattice value of its dangerous argument.
        report_unknown=False: only attacker-controlled values are reported (for sinks
        such as HTTP clients where an unverified argument is the normal case)."""
        if value == UNKNOWN and not report_unknown:
            return
        sink = f"{label or what} (line {node.lineno})"
        if value == TAINTED:
            sources = sorted(self._expr_sources(node))
            owasp = owasp_llm(sources)
            who = "Attacker-controlled input reaches"
            if owasp:
                who = ("AI model output reaches" if any(MODEL_OUTPUT in s for s in sources) else
                       "An argument chosen by an AI model reaches")
            entries = [s for s in sources if not NOT_AN_ENTRY.match(s)]
            local = confirmed in LOCAL_IS_NORMAL and entries and all(map(LOCAL_SOURCE.match, entries))
            if local:
                who = "Command-line or standard input reaches"
            operator = entries and all(map(OPERATOR_SOURCE.match, entries))
            if operator and not local:
                who = "Command-line arguments or standard input reach"
            elif not entries and not owasp:
                who = "Untrusted data, whose entry point is not known, reaches"
            severity = "MEDIUM" if local else "HIGH" if operator or not entries and not owasp else "CRITICAL"
            self._add_issue(confirmed, node, f"{who} {what}" + (
                                "; a prompt injection can control it" if owasp else ""),
                            severity, 2,
                            taint="tainted", sources=sources, sink=sink, **({"owasp": owasp} if owasp else {}))
            self._edge_to_sink(node, label or what)
        elif value == UNKNOWN:
            self._add_issue(risk, node, risk_message or f"{what} with input of unverified origin",
                            risk_severity, taint="unknown", sources=[], sink=sink)
        elif always_risky:
            self._add_issue(risk, node, f"Use of {what} is dangerous; prefer a safer API", "HIGH",
                            taint="clean", sources=[], sink=sink)

    def _rule_out(self):
        """Move the findings that Z3 proves harmless from `issues` to `ruled_out`."""
        kept = []
        for issue in self.issues:
            sink = issue.get("sink") or ""
            why = None
            if issue.get("taint") in ("tainted", "unknown"):
                nodes = self._seen_issues[issue["type"], issue["line"]]
                reasons = [self._prover.prove(n, issue["type"], sink) for n in {id(n): n for n in nodes}.values()]
                why = reasons[0] if all(reasons) else None
            if why is None:
                kept.append(issue)
                continue
            self.ruled_out.append({"type": issue["type"], "line": issue["line"], "sink": sink, "why": why})
            note = RISKY_ANYWAY.get(sink.split(" (line")[0])
            if note:  # os.system() and eval() stay worth a note, whatever reaches them
                kept.append({**issue, "type": note, "taint": "clean", "sources": [], "severity": "HIGH",
                             "confidence": compute_confidence(note, 1), "cwe": CWE.get(note),
                             "message": f"Use of {sink.split(' (line')[0]} is dangerous; prefer a safer API"})
        self.issues = kept

    def _drop_shadowed_risks(self):
        confirmed = {(CWE[i["type"]], i["line"]) for i in self.issues
                     if i.get("taint") == "tainted"}
        self.issues = [i for i in self.issues
                       if i.get("taint") == "tainted" or (i.get("cwe"), i["line"]) not in confirmed]

    def _edge(self, src, dst, kind):
        key = (src, dst, kind)
        if src and dst and src != dst and key not in self._seen_edges:
            self._seen_edges.add(key)
            self.flow_edges.append({"from": src, "to": dst, "type": kind})

    def _edge_to_sink(self, node, what):
        target = f"{what} (line {node.lineno})"
        for n in walk(node):
            if isinstance(n, ast.Name) and self._current_env.get(n.id) == TAINTED:
                self._edge(n.id, target, "sink")
            if isinstance(n, ast.Attribute):
                owner = self._type_of(n.value)
                if owner and owner.sources_of(n.attr):
                    self._edge(f"{owner.name}.{n.attr}", target, "sink")
            src = self._source_label(n) if n is not node else None
            if src:
                self._edge(src, target, "sink")  # source used directly at the sink
            if n is not node and isinstance(n, ast.Call) and isinstance(n.func, ast.Name) \
                    and self._ret_prov.get(n.func.id):
                self._edge(f"{n.func.id}()", target, "sink")  # tainted return value

    def _expr_sources(self, node) -> set:
        """Source labels that can reach the value of `node`."""
        out = set()
        env = getattr(self, "_current_env", {}) or {}
        for n in walk(node):
            label = self._source_label(n)
            if label:
                out.add(label)
            if isinstance(n, ast.Name) and env.get(n.id) == TAINTED:
                out |= self._prov.get(n.id, set())
            if isinstance(n, ast.Attribute):
                owner = self._type_of(n.value)
                if owner:
                    out |= owner.sources_of(n.attr)
            if isinstance(n, ast.Call):
                out |= self._ret_prov.get(dotted(n.func) or "", set())
        return out
