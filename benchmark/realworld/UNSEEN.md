# Unseen CVE test: protocol

Written and committed on 2026-12-26, **before** the detector changes it judges.

## Why

`manifest.json` (270 fix commits) was used to find and fix misses, so results on it
are development results. This test uses other advisories to estimate how the scanner does on bugs
nobody looked at while changing it.

## Data

- `unseen_manifest.json`: 354 reviewed pip advisories, sampled with a fixed seed by
  `collect_unseen.py`. None shares a GHSA id, CVE id or fix commit with `manifest.json`.
- 212 come from repositories that are not in `manifest.json` either.
- sha256: `7f68d21a6739875c1a420cedac1fe0be663467bffbf7d383f43b3381e358dae7`
  (the scorer refuses to run if the file changes).

## Rules

1. Entries, files and per-advisory results are not read before the final score. Only counts are.
2. All tools get the same files: the Python files the fix modified, before and after it.
3. The tools are the final version, version 0.6.0 (the state before the changes), Bandit with
   its default rules, and Semgrep with `p/python` and `p/security-audit` (60 s per rule and
   file instead of the default 5 s, which timed out on large files).
4. **Primary measure:** advisories *localized* (a finding of the right class inside a function the fix
   changed, or within 5 lines) over the six core classes: code injection, command injection,
   deserialization, hardcoded secrets, path traversal and SQL injection.
5. Secondary: detected, fix-sensitive, findings per advisory (noise), new repositories only, all
   eleven classes, and each class.
6. Comparisons use an exact McNemar test on paired advisories, with 95% Wilson intervals.
7. It is scored once. If a scorer bug forces a rerun, the report says so. Any tuning after the
   score turns this into a development set, and a new sample is needed.

## Known limits

- Files are analysed without the rest of their repository, which hides cross-file flows from every tool.
- A fix's changed lines are only a proxy for where the bug is.
- The people and tools that wrote the detector may know some of these projects from elsewhere;
  "unseen" means not used here for development.
- Few unseen hardcoded-secret advisories exist, so that class is effectively absent.
