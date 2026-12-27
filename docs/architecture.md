# Architecture and design decisions

One analysis engine sits in the middle. Every way of using aiverify calls the same engine, so a finding means the same
everywhere.

```mermaid
flowchart LR
  CLI[Command line] --> E
  ACT[GitHub Action] --> CLI
  API[REST API] --> E
  WEB[Web platform] --> W[Background worker] --> E
  MCP[MCP server for AI tools] --> E
  E[Taint engine] --> T[Triage]
  T --> X[Exploit replay]
  T --> R[Repair loop]
  R --> V[Verifier] --> X
  X --> S[Sandbox: process or Docker]
  V --> S
```

## From a repository to a pull request

```mermaid
sequenceDiagram
  participant B as Browser
  participant A as API
  participant W as Worker
  participant P as Scan process
  participant G as GitHub
  B->>A: repository address
  A->>W: queue a scan
  W->>G: latest commit, archive
  W->>P: Python files, in memory
  P-->>W: findings
  B->>A: write a fix
  A->>P: fix, then scan the whole project again
  P-->>B: diff, if the finding is gone and nothing is new
  B->>A: open pull request
  A->>G: branch, one commit, pull request
```

## Decisions and what they cost

| Decision | Why | Price |
|---|---|---|
| **Taint tracking on the syntax tree**, not text patterns | Knows whether an attacker controls a value, so `run(["git", "status"])` is quiet | Slower than patterns, and blind where a call cannot be resolved |
| **Three values** (clean, unknown, tainted) instead of two | "Attacker input reaches this" and "I cannot tell where this comes from" deserve different severities | Unknown findings are still the largest source of noise |
| **Prove a check with Z3** instead of listing known-good patterns | Works for checks nobody has written before, and "ruled out" means every input, not a sample | About 0.1 s per finding that has checks, and only for text whose path can be followed |
| **Replay the attack** to confirm a finding | A recorded `rm` argument is evidence; a pattern match is an opinion | Needs to run code, so it is off for code from strangers |
| **Six independent checks** before a fix is VERIFIED | Measured: a re-scan alone accepts wrong fixes, and so does one exploit. A model we trained passed both by deleting the web page, and `echo done` instead of the command passed five checks | Some correct fixes are refused, and a fix with its own list of allowed values waits for a person |
| **A result for every finding**, not only for the file | A good fix should not be lost because another bug in the same file has none | When a fix fails, the findings are fixed and checked again one by one, which takes longer |
| **Rules before a language model** for fixes | Free, instant, repeatable, and reviewable | Covers only known shapes of code |
| **Fixes edit the original text** | A pull request with one changed line gets read; a reformatted file does not | Every edit has to be proven to give the same program |
| **Models may add warnings, never remove them** | A wrong "this is safe" hides a real bug silently | Cannot use a model to reduce noise |
| **The platform never runs repository code** | Anyone can submit an address | A checked fix there is weaker than a VERIFIED one, and says so |
| **SQLite and one worker** | One file, nothing to operate, enough for a team | One scan at a time; more would need PostgreSQL and a job queue |
| **Scan in a child process** | A huge or odd repository can be stopped without taking the server down | Starting it costs about a second |

## Where things are

| Folder | Contents |
|---|---|
| `aiverify/detectors/` | Taint engine, Z3 proofs, AI-agent sources, rules for unknown libraries |
| `aiverify/triage/` | Exploitability score, explanations with sources |
| `aiverify/verifier/` | Exploit replay, attack variations, behaviour testing, comparing effects, sandbox |
| `aiverify/repair/` | Fix rules, language-model fixes, minimal edits |
| `aiverify/platform/`, `web/` | GitHub client, worker, storage, routes; React frontend |
| `benchmark/` | Every published number can be regenerated from here |
