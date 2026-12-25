# aiverify

A security scanner for Python that **follows attacker input to dangerous calls**,
**proves findings by replaying exploits in a sandbox**, and **repairs them with patches
that must pass four independent checks** before they are accepted.

| | |
|---|---|
| Held-out F1 on the labelled corpus | **90.9%** (Bandit 79.1%) |
| Deliberately vulnerable apps | **11/11** labelled vulnerabilities, 2 false positives (Bandit 10/11, 6) |
| Exploit replay | **69/72** findings confirmed, 0 false confirmations |
| Wrong fixes accepted as VERIFIED | **0/35** held-out bad fixes (6/16 good ones accepted) |
| 266 real CVEs (GitHub Advisory Database) | detected 44% (Bandit 40%), localized 32% (Bandit 26%) |

Start with [Getting started](getting-started.md), or read [How it works](how-it-works.md)
and the [technical report](technical-report.md).
