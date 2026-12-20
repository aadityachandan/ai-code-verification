"""Small dependency-free BM25 retriever over the CWE/OWASP knowledge base."""

from __future__ import annotations

import json
import math
import os
import re
from collections import Counter
from functools import lru_cache

KB_PATH = os.path.join(os.path.dirname(__file__), "kb", "knowledge.json")
_TOKEN = re.compile(r"[a-z0-9]+")
_STOP = {"the", "a", "an", "of", "to", "in", "is", "and", "or", "for", "with", "as", "by",
         "it", "be", "can", "that", "this", "on", "at", "from", "are", "any", "such", "its"}

# Finding vocabulary -> knowledge-base vocabulary (camel case is split first).
_EXPAND = {
    "tainted": "attacker external input untrusted",
    "eval": "eval exec code execution",
    "exec": "exec eval code execution",
    "oscommand": "os command shell",
    "system": "os command shell",
    "popen": "os command shell subprocess",
    "subprocess": "subprocess shell command",
    "sql": "sql query database",
    "execute": "sql query cursor",
    "deserialization": "deserialization pickle yaml",
    "pickle": "pickle deserialization",
    "loads": "pickle deserialization",
    "yaml": "yaml deserialization",
    "path": "path file directory traversal",
    "traversal": "path file directory traversal",
    "open": "open file path",
    "secret": "secret password key credentials",
    "hardcoded": "hard coded credentials secret",
    "mongouri": "credentials password connection",
    "division": "divide zero divisor",
    "zero": "divide zero divisor",
    "loop": "loop infinite",
    "index": "index sequence range",
    "except": "exception caught ignored",
    "exception": "exception catch generic",
    "none": "none comparison",
}


def tokenize(text: str) -> list[str]:
    text = re.sub(r"([a-z])([A-Z])", r"\1 \2", text)  # CommandInjection -> Command Injection
    return [t for t in _TOKEN.findall(text.lower()) if t not in _STOP and len(t) > 1]


def expand(tokens: list[str]) -> list[str]:
    out = list(tokens)
    for t in tokens:
        out += _EXPAND.get(t, "").split()
    return out


class BM25:
    def __init__(self, docs: list[dict], k1: float = 1.4, b: float = 0.75):
        self.docs = docs
        self.k1, self.b = k1, b
        self.tf = [Counter(tokenize(f"{d['title']} {d['title']} {d['text']}")) for d in docs]
        self.len = [sum(c.values()) for c in self.tf]
        self.avg = sum(self.len) / max(1, len(self.len))
        df = Counter(t for c in self.tf for t in c)
        n = len(docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}

    def search(self, query: str, k: int = 3, use_expansion: bool = True) -> list[tuple[float, dict]]:
        q = tokenize(query)
        if use_expansion:
            q = expand(q)
        scores = []
        for i, tf in enumerate(self.tf):
            s = 0.0
            for t in q:
                f = tf.get(t)
                if f:
                    s += self.idf[t] * f * (self.k1 + 1) / (
                        f + self.k1 * (1 - self.b + self.b * self.len[i] / self.avg))
            if s > 0:
                scores.append((s, self.docs[i]))
        scores.sort(key=lambda x: -x[0])
        return scores[:k]


@lru_cache(maxsize=1)
def default_index() -> BM25:
    with open(KB_PATH, encoding="utf-8") as f:
        return BM25(json.load(f))


def query_for(issue: dict, include_cwe: bool = False) -> str:
    """Build a retrieval query from a finding. The CWE id is excluded by default so that
    retrieval is evaluated on the finding's text, not on an ID lookup."""
    parts = [issue.get("type", ""), issue.get("message", ""), issue.get("sink") or ""]
    if include_cwe and issue.get("cwe"):
        parts.append(issue["cwe"])
    return " ".join(parts)


def retrieve(issue: dict, k: int = 3) -> list[dict]:
    """Top-k passages for a finding: retrieval over its text, re-ranked so passages for the
    finding's own CWE come first when the detector assigned one."""
    hits = default_index().search(query_for(issue), k=12)
    cwe = issue.get("cwe")
    same = [h for h in hits if h[1]["cwe"] == cwe]
    if same:  # the detector already knows the class: don't pad with other weaknesses
        hits = same
    order = {"definition": 0, "python": 1, "fix": 2}
    top = sorted(hits, key=lambda h: -h[0])[:k]
    top.sort(key=lambda h: order.get(h[1]["section"], 3))  # read as: what, where, how to fix
    return [{**doc, "score": round(score, 3)} for score, doc in top]
