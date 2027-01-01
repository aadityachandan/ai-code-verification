# Getting started

## Install

```bash
pip install "aiverify-scanner[ai,api] @ git+https://github.com/aadityachandan/ai-code-verification"
```

Extras: `ai` (Gemini repair), `api` (REST server), `xml`, `dev`.

## Scan

```bash
aiverify src/ --scan-only                 # findings only
aiverify src/ --scan-only --triage        # rank by exploitability, cited explanations
aiverify src/ --scan-only --confirm       # replay attack payloads in a sandbox (runs the code)
aiverify src/ --scan-only --sarif out.sarif --fail-on high
aiverify src/ --scan-only --baseline origin/main --markdown pr.md   # new findings only
```

Folders are analysed as one project, so taint flows across imports between modules
(`--no-cross-file` turns this off).

## Repair

```bash
export GEMINI_API_KEY=...                 # optional: AI repair attempts
aiverify app.py                           # rules first, then AI with verifier feedback
aiverify app.py --no-ai --attempts 1
```

A patch is only accepted when it parses, the re-scan shows the targeted findings gone
with nothing new, it still does the same as before with ordinary input, and the exploit that
worked on the original no longer works.

The report has a result for every finding, so one bug without a fix does not hide the others:

```text
⚠️ Result: PARTIAL
  1 of 2 finding(s) fixed and verified
  ✅ SQLInjection (line 6): fixed and verified
  ❌ CommandInjection (line 9): still there. No automatic fix
```

## Suppressing findings

```python
eval(expr)  # aiverify: ignore[EvalUsage]
os.system(cmd)  # nosec
```

## Web platform and API

```bash
aiverify-api                   # http://localhost:8000, API docs at /docs
docker compose up --build
```
