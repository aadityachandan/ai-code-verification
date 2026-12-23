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
| Held-out F1 (22 vulnerable / 12 safe) | **90.9%** | 79.1% |
| Held-out false-positive rate | **16.7%** | 33.3% |
| Real vulnerable apps: found / false positives | **11/11 / 2** | 10/11 / 6 |
| Findings confirmed by exploit replay | **69/72** | n/a |
| Exploitability vs severity ranking, held-out ROC AUC | **0.798** vs 0.696 | n/a |
| 266 real CVEs: detected / localized / fix-sensitive | **44%** / **32%** / **17%** | 40% / 26% / 11% |

The first real-CVE run told a different story from the labelled corpus: aiverify
detected 32% against Bandit's 40%, far behind on command (13% vs 44%) and SQL injection
(32% vs 70%). Reading the misses showed two patterns: command lines passed as variables
or via `["bash", "-c", ...]`, and SQL text built by interpolation and handed to
project-specific wrappers (`self._query(req)`) rather than `execute()`. aiverify now
treats `sh -c` scripts as shell sinks, reports variable command lines of unknown origin
as medium-severity risks, and reports interpolated SQL text where it is built when it
never reaches a modelled sink (reported once, at the sink, when it does).

Following up the remaining command-injection misses exposed two general faults: only the
first of several same-named methods in a file was analysed (so a second class's `run()` or
`get()` was skipped), and a value stored with `self.command = command` lost its unknown
origin when read in another method. Fixing both added 335 findings (7%) over the 947 CVE
file revisions, about half of them broad-exception warnings.

| Real CVEs, localized | first run | sinks modelled | methods and attributes | Bandit |
|---|---|---|---|---|
| All classes | 24% | 30% | **32%** | 26% |
| SQL injection | 20% | 42% | **45%** | 40% |
| Command injection | 6% | 14% | 17% | **24%** |

These changes were guided by misses in this same CVE set, so the later columns are not
results on unseen CVEs.

The held-out false-positive rate (16.7%) and the false positives on the real vulnerable
apps (2) did not change. Confirmed-taint findings stay rare on CVEs (5%) because only the
files the fix changed are scanned and the input usually enters elsewhere.

The three unconfirmed findings are deliberate: when a local command-line user supplies
the whole file path, reading it is their own privilege, not traversal.

## Limitations

- Command injection recall on real CVEs is still below Bandit's (17% vs 24% localized):
  aiverify does not report fixed programs with parameter-derived arguments
  (`["git", "clone", url]`), where option injection is possible.
- The labelled corpus is small and written for this project; held-out results rest on
  few cases.
- Rule-only repair verifies 55 of 85 cases. On the 22 held-out cases, rules alone verify 14
  and rules followed by Gemini (up to 3 attempts) verify 16, from a single run. The fix
  rules were written with the corpus, including held-out cases, in view, so these are not
  unseen-data results.
- A hardcoded-secret fix is verified on the assumption that the new environment variable is
  set to the old value. The check that the secret is gone covers constants, concatenation,
  joins and any module-level value, but not a value re-assembled or decoded inside a function.
- The exploit sandbox replaces dangerous calls but is not a security boundary; it is only
  run on code the user chose to execute.
- Cross-file analysis resolves direct imports; dynamic dispatch, decorators that wrap
  calls, and class hierarchies across modules are not modelled.
