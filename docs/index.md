# aiverify

A security scanner for Python that **follows attacker input to dangerous calls**,
**proves findings by replaying exploits in a sandbox**, and **repairs them with patches
that must pass six independent checks** before they are accepted.

| | |
|---|---|
| Held-out F1 on the labelled corpus | **95.2%** (Bandit 79.1%) |
| Deliberately vulnerable apps | **13/13** labelled vulnerabilities, 2 false positives (Bandit 11/13, 6) |
| Exploit replay | **69/72** findings confirmed, 0 false confirmations |
| Wrong fixes accepted as VERIFIED | **0/35** held-out bad fixes; of 94 fixes with real test results, **0/66** useless or broken ones and 24/28 working ones (5/66 and 13/28 in the blind first run) |
| AI agent code (25 held-out programs) | **15/15** found, 0 false alarms (Bandit 11/15 and 4, Semgrep 8/15 and 2) |
| **Code written by four AI models**, attacked for real | 24 of 114 working programs are vulnerable; reports **15** of them (Bandit 7, Semgrep 5) |
| **194 real CVEs never used in development**, scored once | points at the fixed function in **40%** (Bandit 36%, not a significant difference; Semgrep 22%) |
| 266 real CVEs (GitHub Advisory Database) | detected 46% (Bandit 40%), localized 34% (Bandit 26%); used during development |

**[Try it in your browser](try/index.html)**: nothing to install, and your code stays on your computer.

Start with [Getting started](getting-started.md), or read [How it works](how-it-works.md)
and the [technical report](technical-report.md).
