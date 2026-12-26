"""aiverify REST API.

Configuration (environment variables):
    AIVERIFY_API_KEY           if set, every /v1 request needs header `X-API-Key: <key>`
    AIVERIFY_DB                SQLite path for scan history (default: data/aiverify.db)
    AIVERIFY_MAX_CODE_BYTES    request size limit for submitted code (default: 200000)
    AIVERIFY_ALLOW_EXECUTION   "1" to allow the behaviour check, which RUNS submitted code in
                               the sandbox subprocess. Off by default: only enable it when
                               the service runs in an isolated container.
    AIVERIFY_ALLOW_AI          "0" to disable LLM repair even if GEMINI_API_KEY is set
    AIVERIFY_PLATFORM          "0" to turn off the web platform (/app), which downloads and scans
                               public GitHub repositories. It never runs their code.
    AIVERIFY_PLATFORM_DB       SQLite path for its projects (default: platform.db beside AIVERIFY_DB)
    AIVERIFY_GITHUB_TOKEN      lets the platform open pull requests and read private repositories.
                               Needs AIVERIFY_API_KEY too, or anyone could use the token.
    HOST / PORT                bind address for `aiverify-api` (default 127.0.0.1:8000)

Run:  aiverify-api      or      uvicorn api.server:app
"""

from __future__ import annotations

import hashlib
import hmac
import os
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field

from aiverify.api.storage import ScanStore
from aiverify.cli import __version__, analyze_code
from aiverify.utils.sarif import to_sarif


def _flag(name: str, default: str = "0") -> bool:
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    api_key: Optional[str] = field(default_factory=lambda: os.getenv("AIVERIFY_API_KEY") or None)
    db_path: str = field(default_factory=lambda: os.getenv("AIVERIFY_DB", "data/aiverify.db"))
    max_code_bytes: int = field(
        default_factory=lambda: int(os.getenv("AIVERIFY_MAX_CODE_BYTES", "200000")))
    allow_execution: bool = field(default_factory=lambda: _flag("AIVERIFY_ALLOW_EXECUTION"))
    allow_ai: bool = field(default_factory=lambda: _flag("AIVERIFY_ALLOW_AI", "1"))
    platform: bool = field(default_factory=lambda: _flag("AIVERIFY_PLATFORM", "1"))
    platform_db: Optional[str] = field(default_factory=lambda: os.getenv("AIVERIFY_PLATFORM_DB") or None)
    github_token: Optional[str] = field(default_factory=lambda: os.getenv("AIVERIFY_GITHUB_TOKEN") or None)
    github_api: str = field(default_factory=lambda: os.getenv("AIVERIFY_GITHUB_API", "https://api.github.com"))


# ----------------------------------------------------------------- schemas --

class ScanRequest(BaseModel):
    code: str = Field(description="Python source code to analyse")
    filename: str = Field("snippet.py", max_length=255)
    triage: bool = Field(True, description="Rank findings by exploitability and attach "
                                           "cited explanations")
    explain_with_ai: bool = Field(False, description="Word explanations with the LLM "
                                                     "(citations are validated)")
    confirm_exploits: bool = Field(
        False, description="Replay attack payloads in the sandbox (runs the submitted code; "
                           "requires AIVERIFY_ALLOW_EXECUTION=1)")


class RepairRequest(ScanRequest):
    use_ai: bool = Field(False, description="Ask the LLM if rule-based fixes don't verify")
    max_ai_attempts: int = Field(3, ge=1, le=5)
    check_behaviour: bool = Field(
        False, description="Differential behaviour testing (runs the code in a sandbox)")


# ------------------------------------------------------------------- app --

def create_app(settings: Optional[Settings] = None) -> FastAPI:
    settings = settings or Settings()
    store = ScanStore(settings.db_path)
    if settings.github_token and not settings.api_key:
        raise RuntimeError("AIVERIFY_GITHUB_TOKEN needs AIVERIFY_API_KEY: without a key, anyone who can reach "
                           "this server could use the token.")
    platform = None
    if settings.platform:
        from aiverify.platform.github import GitHub
        from aiverify.platform.jobs import Worker
        from aiverify.platform.store import Store
        projects = Store(settings.platform_db or (":memory:" if settings.db_path == ":memory:" else os.path.join(
            os.path.dirname(settings.db_path), "platform.db")))
        github = GitHub(settings.github_token, settings.github_api)
        platform = projects, github, Worker(projects, github)

    @asynccontextmanager
    async def lifespan(_app):
        if platform:
            platform[2].start()
        yield
        if platform:
            platform[2].stop()
            platform[0].close()
        store.close()

    app = FastAPI(
        lifespan=lifespan,
        title="aiverify",
        version=__version__,
        description="Taint-analysis security scanner for Python with verified, "
                    "AI-assisted repair.",
    )
    app.state.settings = settings
    app.state.store = store

    def require_key(x_api_key: Optional[str] = Header(None)):
        if settings.api_key and not (
                x_api_key and hmac.compare_digest(x_api_key, settings.api_key)):
            raise HTTPException(status_code=401, detail="Missing or invalid X-API-Key")

    def check_size(code: str):
        if len(code.encode("utf-8")) > settings.max_code_bytes:
            raise HTTPException(status_code=413,
                                detail=f"Code exceeds {settings.max_code_bytes} bytes")

    def sha(code: str) -> str:
        return hashlib.sha256(code.encode("utf-8")).hexdigest()

    def explainer(req: ScanRequest):
        if not (req.triage and req.explain_with_ai and settings.allow_ai):
            return None
        from aiverify.repair.ai_repair import gemini_text_llm
        return gemini_text_llm()

    def require_execution(req):
        if getattr(req, "confirm_exploits", False) and not settings.allow_execution:
            raise HTTPException(
                status_code=403,
                detail="Exploit confirmation executes submitted code and is disabled on this "
                       "server (set AIVERIFY_ALLOW_EXECUTION=1 in an isolated deployment).")

    def scan(req: ScanRequest) -> dict:
        check_size(req.code)
        require_execution(req)
        data = analyze_code(req.code, repair=False, triage=req.triage,
                            explain_llm=explainer(req), confirm_exploits=req.confirm_exploits)
        if "error" in data:
            raise HTTPException(status_code=422, detail=data["error"])
        return data

    from aiverify.verifier.sandbox import SandboxError

    @app.exception_handler(SandboxError)
    def sandbox_unavailable(request, exc):
        from fastapi.responses import JSONResponse
        return JSONResponse(status_code=503, content={"detail": f"Sandbox unavailable: {exc}"})

    static = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "platform", "static")
    has_ui = platform is not None and os.path.isfile(os.path.join(static, "index.html"))

    @app.get("/", include_in_schema=False)
    def root():
        from fastapi.responses import RedirectResponse
        return RedirectResponse("/app/" if has_ui else "/docs")

    if platform:
        from aiverify.platform.routes import create_router
        app.include_router(create_router(*platform), dependencies=[Depends(require_key)])
    if has_ui:
        from fastapi.staticfiles import StaticFiles
        app.mount("/app", StaticFiles(directory=static, html=True), name="app")

    @app.get("/health")
    def health():
        from aiverify.repair.ai_repair import _get_api_key
        return {
            "status": "ok",
            "version": __version__,
            "auth_required": bool(settings.api_key),
            "execution_enabled": settings.allow_execution,
            "ai_available": settings.allow_ai and bool(_get_api_key()),
        }

    @app.post("/v1/scan", dependencies=[Depends(require_key)])
    def scan_endpoint(req: ScanRequest):
        """Detect bugs and vulnerabilities (no repair, no code execution)."""
        data = scan(req)
        row = store.add("scan", req.filename, sha(req.code), data["issues"],
                        data["original_score"], None, data)
        return {"id": row["id"], "filename": req.filename, **data}

    @app.post("/v1/scan/sarif", dependencies=[Depends(require_key)])
    def scan_sarif(req: ScanRequest):
        """Same as /v1/scan, returned as SARIF 2.1.0."""
        return to_sarif([(req.filename, scan(req))], base_dir=".")

    @app.post("/v1/repair", dependencies=[Depends(require_key)])
    def repair_endpoint(req: RepairRequest):
        """Detect, repair and verify. Returns the full repair report and diff."""
        check_size(req.code)
        require_execution(req)
        if req.check_behaviour and not settings.allow_execution:
            raise HTTPException(
                status_code=403,
                detail="Behaviour checking executes submitted code and is disabled on this "
                       "server (set AIVERIFY_ALLOW_EXECUTION=1 in an isolated deployment).")
        data = analyze_code(req.code, use_ai=req.use_ai and settings.allow_ai,
                            max_ai_attempts=req.max_ai_attempts,
                            check_behaviour=req.check_behaviour,
                            triage=req.triage, explain_llm=explainer(req),
                            confirm_exploits=req.confirm_exploits)
        if "error" in data:
            raise HTTPException(status_code=422, detail=data["error"])
        row = store.add("repair", req.filename, sha(req.code), data["issues"],
                        data["fixed_score"], data["repair"]["status"], data)
        return {"id": row["id"], "filename": req.filename, **data}

    @app.get("/v1/scans", dependencies=[Depends(require_key)])
    def list_scans(limit: int = Query(20, ge=1, le=200), offset: int = Query(0, ge=0)):
        """Scan history, newest first (summaries only)."""
        return {"items": store.list(limit, offset), "limit": limit, "offset": offset}

    @app.get("/v1/scans/{scan_id}", dependencies=[Depends(require_key)])
    def get_scan(scan_id: str):
        row = store.get(scan_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        return row

    return app


app = create_app()


def run():
    import uvicorn

    uvicorn.run("aiverify.api.server:app", host=os.getenv("HOST", "127.0.0.1"),
                port=int(os.getenv("PORT", "8000")))
