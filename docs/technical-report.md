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

The three unconfirmed findings are deliberate: when a local command-line user supplies
the whole file path, reading it is their own privilege, not traversal.

## Limitations

- The labelled corpus is small and written for this project; held-out results rest on
  few cases.
- Rule-only repair verifies 8 of 85 cases; the LLM path needs an API key to be measured.
- The exploit sandbox replaces dangerous calls but is not a security boundary; it is only
  run on code the user chose to execute.
- Cross-file analysis resolves direct imports; dynamic dispatch, decorators that wrap
  calls, and class hierarchies across modules are not modelled.
