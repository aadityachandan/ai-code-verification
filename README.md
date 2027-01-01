# aiverify

[![CI](https://github.com/aadityachandan/ai-code-verification/actions/workflows/ci.yml/badge.svg)](https://github.com/aadityachandan/ai-code-verification/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-online-0f5c55)](https://aadityachandan.github.io/ai-code-verification/)

**Finds security bugs in Python, proves them by replaying the attack, and checks that the fix really works.**

![Demo: a repository is scanned, a SQL injection is traced from the request to the query, and a checked fix becomes a pull request](https://raw.githubusercontent.com/aadityachandan/ai-code-verification/main/docs/demo.gif)

<sub>Recorded on a small demo shop with a simulated GitHub.</sub>

## Try it

**[In your browser](https://aadityachandan.github.io/ai-code-verification/try/)**, with nothing to install. Your code stays on your computer. Or:

```bash
pip install "aiverify-scanner[api] @ git+https://github.com/aadityachandan/ai-code-verification"

aiverify src/ --scan-only                  # find: only reads your code
aiverify src/ --scan-only --confirm        # prove: runs it with harmless recorders in place of dangerous calls
aiverify file.py --no-ai                   # fix: every fix is scanned, tested and attacked again
aiverify-api                               # web platform on http://127.0.0.1:8000
```

## How it works

```mermaid
flowchart LR
  A[Python code] --> B[Find<br>follow attacker input to dangerous calls]
  B --> Z[Rule out<br>Z3 proves that a check holds] --> C[Prove<br>replay the attack in a sandbox]
  C --> D[Fix<br>rules, then optionally a language model]
  D --> E{Parses? Clean scan?<br>Still does its job? Attacks fail?}
  E -->|yes| F[Verified fix]
  E -->|no| D
```

It covers injection (commands, SQL, code, templates), path traversal, deserialization, SSRF, XSS, open redirects, XXE, hardcoded
secrets and unsafe settings, including [code written for AI agents](https://aadityachandan.github.io/ai-code-verification/how-it-works/).

## Results

| Test | aiverify | Bandit | Semgrep (free rules) |
|---|---|---|---|
| **194 real CVEs never used in development:** points at the function the fix changed | **40%** | 36% | 22% |
| **114 working programs written by four AI models,** 24 of them vulnerable: reported | **15 of 24** | 7 | 5 |
| The same programs, 90 of which resisted every attack: false alarms | 12 | 28 | **11** |
| Three deliberately vulnerable apps: found / false alarms | **13 of 13** / 2 | 11 of 13 / 6 | not run |
| 35 wrong fixes: accepted | **0** | 17 (by re-scanning) | not run |
| 94 fixes written by Gemini: broken ones accepted / secure ones accepted | **0 of 52** / 34 of 42 | not run | not run |
| **207 new fixes written by two Gemini models, tested and attacked for real:** bad ones called VERIFIED / good ones called VERIFIED | **3 of 104** / 42 of 103 | not run | not run |

The CVE test was [fixed in advance](https://github.com/aadityachandan/ai-code-verification/blob/main/benchmark/realworld/UNSEEN.md) and [scored once](https://github.com/aadityachandan/ai-code-verification/blob/main/benchmark/results/UNSEEN.md). The lead over Bandit is **not statistically
significant** (p = 0.15), and aiverify reports more findings per CVE (3.6 against 2.2). The wrong fixes were written by the author of the tool.
[All results and how to reproduce them](https://aadityachandan.github.io/ai-code-verification/benchmarks/)

The AI-written programs were requested without a word about security, then [attacked for real in a container](https://github.com/aadityachandan/ai-code-verification/blob/main/benchmark/aicode/PROTOCOL.md). The rules were
fixed before any model was asked. The lead over Bandit there is significant (p = 0.02), but the author of the scanner chose the 29 tasks.

The last row is a [blind test](https://github.com/aadityachandan/ai-code-verification/blob/main/benchmark/blindfix/PROTOCOL.md): the checker was frozen before the models were asked, and [scored once](https://github.com/aadityachandan/ai-code-verification/blob/main/benchmark/results/BLINDFIX2.md). It was the second round. The [first](https://github.com/aadityachandan/ai-code-verification/blob/main/benchmark/results/BLINDFIX1.md), with other fixes for the same programs, gave 13 of 67 and 35 of 111, and its causes were fixed.
So VERIFIED was right in 42 of 45 cases, and no fix called VERIFIED could be attacked. The price is that more than half of the good fixes are left for a person to check.

**Known weak spots**

- **False alarms:** on ten projects the scanner had never seen, 100 of 117 critical findings were false alarms, 5 were by design and 12 were
  [possible weaknesses](https://github.com/aadityachandan/ai-code-verification/blob/main/benchmark/results/FRESH.md). Version 0.8.0 reported 144 critical findings there, with the same 12.
- **Fetching addresses chosen by a user (SSRF):** all 8 AI-written programs that do this were vulnerable, and no tool in that test reported any.
  aiverify now warns about them and can fix most of them, but on real SSRF bugs it still points to the right place in only 4 of 40 (1 before).
- **Command injection:** Bandit finds more of it in real projects (51% against 39%).
- **Ranking:** on real projects the exploitability score puts real bugs first [better than severity does](https://github.com/aadityachandan/ai-code-verification/blob/main/experiments/ranking/RESULTS.md) (AUC 0.62 against 0.46),
  but that is still far from reliable.

## Documentation

[Getting started](https://aadityachandan.github.io/ai-code-verification/getting-started/) ·
[Web platform](https://aadityachandan.github.io/ai-code-verification/platform/) ·
[GitHub Action](https://aadityachandan.github.io/ai-code-verification/ci/) ·
[MCP server](https://aadityachandan.github.io/ai-code-verification/mcp/) ·
[REST API](https://aadityachandan.github.io/ai-code-verification/api/) ·
[Architecture](https://aadityachandan.github.io/ai-code-verification/architecture/) ·
[Technical report](https://aadityachandan.github.io/ai-code-verification/technical-report/)

## Develop

```bash
pip install -e ".[all,dev]"
pytest
```

`aiverify/` is the scanner, verifier, repair and server. `web/` is the frontend, `benchmark/` the test sets and results.
[`experiments/`](https://github.com/aadityachandan/ai-code-verification/blob/main/experiments/README.md) holds ideas that were built, measured and not good enough to ship, such as
[a small model trained to write fixes](https://github.com/aadityachandan/ai-code-verification/blob/main/experiments/own_model/README.md).

## License

[MIT](https://github.com/aadityachandan/ai-code-verification/blob/main/LICENSE): use it, change it and share it, as long as the copyright notice stays with it.
Parts from other projects are listed in the [third-party notices](https://github.com/aadityachandan/ai-code-verification/blob/main/THIRD_PARTY_NOTICES.md).
