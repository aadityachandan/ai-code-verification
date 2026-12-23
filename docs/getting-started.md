# Getting started

## Install

```bash
pip install "aiverify-scanner[ai,api,ui] @ git+https://github.com/aadityachandan/ai-code-verification"
```

Extras: `ai` (Gemini repair), `api` (REST server), `ui` (Streamlit), `xml`, `dev`.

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
with nothing new, differential testing finds no behaviour change, and the exploit that
worked on the original no longer works.

## Suppressing findings

```python
eval(expr)  # aiverify: ignore[EvalUsage]
os.system(cmd)  # nosec
```

## Web UI and API

```bash
streamlit run ui.py            # http://localhost:8501
aiverify-api                   # http://localhost:8000/docs
docker compose up --build
```
