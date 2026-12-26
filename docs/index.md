# aiverify

A security scanner for Python that **follows attacker input to dangerous calls**,
**proves findings by replaying exploits in a sandbox**, and **repairs them with patches
that must pass four independent checks** before they are accepted.

| | |
|---|---|
| Held-out F1 on the labelled corpus | **90.9%** (Bandit 79.1%) |
| Deliberately vulnerable apps | **13/13** labelled vulnerabilities, 2 false positives (Bandit 11/13, 6) |
| Exploit replay | **69/72** findings confirmed, 0 false confirmations |
| Wrong fixes accepted as VERIFIED | **0/35** held-out bad fixes (6/16 good ones accepted) |
| AI agent code (25 held-out programs) | **15/15** found, 0 false alarms (Bandit 11/15 and 4, Semgrep 8/15 and 2) |
| 266 real CVEs (GitHub Advisory Database) | detected 47% (Bandit 40%), localized 35% (Bandit 26%); used during development |

Start with [Getting started](getting-started.md), or read [How it works](how-it-works.md)
and the [technical report](technical-report.md).
