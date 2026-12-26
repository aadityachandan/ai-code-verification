# aiverify

[![CI](https://github.com/aadityachandan/ai-code-verification/actions/workflows/ci.yml/badge.svg)](https://github.com/aadityachandan/ai-code-verification/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-online-0f5c55)](https://aadityachandan.github.io/ai-code-verification/)

A security scanner for Python that **follows attacker input to dangerous calls**, **replays the attack** to prove a finding, and
**writes fixes that have to survive that attack** before it calls them verified.

![Demo: a SQL injection is found, the exploit is confirmed in the sandbox, and the fix is verified](https://raw.githubusercontent.com/aadityachandan/ai-code-verification/main/docs/demo.gif)

```bash
pip install "git+https://github.com/aadityachandan/ai-code-verification"
aiverify src/ --scan-only            # find problems
aiverify app.py --no-ai --confirm    # prove them and write verified fixes (runs the code in a sandbox)
```

## What it does

- **Taint analysis** through functions, objects and files, with models for Flask, Django, FastAPI and aiohttp. Covers injection
  (commands, SQL, code, templates), path traversal, deserialization, SSRF, XSS, open redirects, XXE, secrets and unsafe settings.
- **AI agents:** what a language model replies, and what it passes to tools, counts as attacker-controlled, because a prompt injection can steer both.
- **Exploit replay:** the code runs with attack input and dangerous calls replaced by recorders, as a process or in Docker.
- **Verified repair:** rules first, then optionally Gemini. A fix must parse, pass a new scan, behave the same on generated inputs, and stop every variation of the attack.
- **Where you work:** command line, [web platform](#web-platform), REST API, GitHub Action with SARIF and comments, pre-commit, and an
  [MCP server](https://aadityachandan.github.io/ai-code-verification/mcp/) for AI coding tools.

## Results

| Test | aiverify | Bandit | Semgrep |
|---|---|---|---|
| **194 real CVEs never used in development:** tool points at the function the fix changed | **40%** | 36% | 22% |
| The same, only the 104 from projects never used in development | **47%** | 37% | 24% |
| 142 labelled cases, held-out part, F1 | **90.9%** | 79.1% | not run |
| Three deliberately vulnerable apps: found / false alarms | **13 of 13** / 2 | 11 of 13 / 6 | not run |
| 25 held-out AI agent programs: found / false alarms | **15 of 15** / 0 | 11 of 15 / 4 | 8 of 15 / 2 |
| 35 wrong fixes, held out: accepted | **0** | 17 (by re-scanning) | not run |

**The CVE test is the one to trust.** Its list and rules were [committed](benchmark/realworld/UNSEEN.md) before the scanner was improved, and it was
[scored once](benchmark/results/UNSEEN.md). The lead over Semgrep's free rules is clear. The lead over Bandit is **not statistically significant** in the main
comparison (p = 0.15), and aiverify reports more: 3.6 findings per CVE against 2.2. Bandit is better at command injection (51% against 39%);
aiverify is far better at path traversal (31% against 8%).

**Read these with care.** Except for the CVEs and the three apps, the test programs were written by the author of the tool.
Two of the 13 bugs in the apps were labelled after aiverify found them.

More numbers: 69 of 72 findings proven by replay with no false confirmation; 55 of 85 vulnerable cases repaired and verified by rules alone.
Every number can be [regenerated](https://aadityachandan.github.io/ai-code-verification/benchmarks/), and the
[technical report](https://aadityachandan.github.io/ai-code-verification/technical-report/) explains how each was measured.

### What it is not good at

- **False alarms on large projects.** On ten big open-source projects (1.28 million lines), 14 of the 20 critical findings were
  false alarms and [none of the 20 was a real vulnerability](benchmark/results/LARGE.md). It does not understand permission checks or project-specific validation.
- **Command injection in real projects,** where Bandit points at more of the known bugs (51% against 39% on the unseen CVEs).
- **Ranking:** its exploitability score currently orders findings [less well than plain severity](benchmark/results/TRIAGE.md). Use it for the written reasons.
- **Fixes on real code:** 7 of 12 critical findings in the three vulnerable apps get a fix that passes a new scan, after the rules were extended for them.

## Web platform

Paste a GitHub address and get a scan of the whole repository, the path of the attacker's input for each finding, a fix that is
checked by scanning the project again, and a pull request with one click. Repository code is read, never run.

![A finding with its fix](https://raw.githubusercontent.com/aadityachandan/ai-code-verification/main/docs/platform-finding.png)

```bash
pip install "aiverify-scanner[api] @ git+https://github.com/aadityachandan/ai-code-verification"
aiverify-api                         # http://127.0.0.1:8000, or: docker compose up --build
```

[Settings and safety](https://aadityachandan.github.io/ai-code-verification/platform/)

## Use it in CI

```yaml
- uses: aadityachandan/ai-code-verification@main
  id: aiverify
  with:
    path: src
    fail-on: high
- uses: github/codeql-action/upload-sarif@v3     # findings appear in the Security tab
  if: always()
  with:
    sarif_file: ${{ steps.aiverify.outputs.sarif-file }}
```

It can also report [only what a pull request adds, and comment on it](https://aadityachandan.github.io/ai-code-verification/ci/).

## How it works

```mermaid
flowchart LR
  A[Source code] --> B[Taint engine]
  B --> C[Findings with CWE]
  C --> D[Exploit replay]
  C --> E[Repair: rules, then a model]
  E --> F{Parses? Clean scan?<br>Same behaviour? Attacks fail?}
  F -->|yes| G[Verified fix]
  F -->|no| E
```

[How it works](https://aadityachandan.github.io/ai-code-verification/how-it-works/) and
[architecture and design decisions](https://aadityachandan.github.io/ai-code-verification/architecture/)

## Develop

```bash
pip install -r requirements-dev.txt
pytest
cd web && npm ci && npm run build    # only after changing the frontend
```

| Folder | Contents |
|---|---|
| `aiverify/` | Scanner, verifier, repair, API, platform, MCP server |
| `web/` | React frontend of the platform |
| `benchmark/` | Test sets, scoring scripts and results |
| `ui.py` | Streamlit demo for a single file |
