# Technical report

## Problem

Pattern-matching scanners such as Bandit report every call to a dangerous API, so
developers learn to ignore them; LLM "auto-fix" tools produce patches nobody has checked.
aiverify asks two questions of every finding and every patch: *can an attacker actually
reach this?* and *does the fix really remove the attack without changing behaviour?*

## Approach

1. **Flow-sensitive, interprocedural taint analysis** over a three-point lattice, with
   framework models (Flask, Django, FastAPI, aiohttp), sanitiser and guard recognition, and
   cross-module call resolution.
2. **Explainable exploitability triage**: CWE impact × source reachability × path factor,
   with BM25-retrieved, citation-checked explanations.
3. **Exploit replay**: sources return payloads, sinks become recorders; per-class judges
   decide whether the attack survived (e.g. a quote-aware shell tokenizer).
4. **Verified repair**: rules, then an LLM with structured output and verifier feedback;
   accepted only after syntax, re-analysis, Hypothesis differential testing and exploit
   replay with bypass variants.

## Results

| Evaluation | aiverify | Bandit |
|---|---|---|
| Held-out F1 (22 vulnerable / 12 safe) | **88.4%** | 79.1% |
| Held-out false-positive rate | **16.7%** | 33.3% |
| Real vulnerable apps: found / false positives | **11/11 / 2** | 10/11 / 6 |
| Findings confirmed by exploit replay | **67/70** | n/a |
| Exploitability vs severity ranking, held-out ROC AUC | **0.803** vs 0.664 | n/a |
| 266 real CVEs: detected / localized / fix-sensitive | 32% / 24% / **12%** | **40%** / **26%** / 11% |

On real CVEs the picture changes. aiverify is far ahead on path traversal (62% vs 2%),
tied on code injection (32%) and secrets (75%), and well behind on command injection (13%
vs 44%) and SQL injection (32% vs 70%). Bandit flags every `subprocess` call and every
SQL string; aiverify reports only when it can show an attacker-reachable or unverified
argument, and in these projects the input usually enters in a different file from the
one the fix changed (only those files were scanned), so confirmed-taint findings are rare
(5%). The labelled-corpus numbers should therefore be read as precision on known
patterns, not as real-world recall.

The three unconfirmed findings are deliberate: when a local command-line user supplies
the whole file path, reading it is their own privilege, not traversal.

## Limitations

- On real CVEs, recall for command and SQL injection is well below Bandit's; next steps
  are reporting subprocess calls with parameter-derived arguments and modelling SQL built
  in helper functions and query builders.
- The labelled corpus is small and written for this project; held-out results rest on
  few cases.
- Rule-only repair verifies 8 of 85 cases; the LLM path needs an API key to be measured.
- The exploit sandbox replaces dangerous calls but is not a security boundary; it is only
  run on code the user chose to execute.
- Cross-file analysis resolves direct imports; dynamic dispatch, decorators that wrap
  calls, and class hierarchies across modules are not modelled.
