# REST API

`aiverify-api` (or the Docker image) serves OpenAPI docs at `/docs`.

| Endpoint | Purpose |
|---|---|
| `POST /v1/scan` | findings, with triage by default; `confirm_exploits` needs execution enabled |
| `POST /v1/scan/sarif` | the same as SARIF 2.1.0 |
| `POST /v1/repair` | verified repair; `check_behaviour` needs execution enabled |
| `GET /v1/scans`, `/v1/scans/{id}` | history (a hash of the code is stored, never the code) |
| `GET /health` | status and enabled features |

| Variable | Default | Meaning |
|---|---|---|
| `AIVERIFY_API_KEY` | unset | require `X-API-Key` |
| `AIVERIFY_ALLOW_EXECUTION` | `0` | allow behaviour checks / exploit replay (runs submitted code) |
| `AIVERIFY_ALLOW_AI` | `1` | allow Gemini calls |
| `AIVERIFY_MAX_CODE_BYTES` | `200000` | request size limit |
| `AIVERIFY_DB` | `data/aiverify.db` | SQLite history |

!!! warning
    Execution features run submitted code in a subprocess with dangerous calls replaced.
    That is not a security boundary: only enable them for trusted users, inside the
    hardened container (`docker-compose.yml` drops capabilities, read-only root, pid and
    memory limits).

## Deploying a demo

`render.yaml` is a Render blueprint for a free, scan-only public instance:
New + → Blueprint → select the repository.
