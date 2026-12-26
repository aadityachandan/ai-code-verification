"""HTTP routes of the web platform."""

from __future__ import annotations

import os
import secrets
import threading

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from aiverify.platform import jobs
from aiverify.platform.github import GitHub, GitHubError, parse_repo
from aiverify.platform.store import Store

MAX_WAITING = 20


class NewProject(BaseModel):
    url: str = Field(max_length=300)


def create_router(store: Store, github: GitHub, worker: jobs.Worker) -> APIRouter:
    api = APIRouter(prefix="/api", tags=["platform"])
    busy = threading.Lock()  # one fix or pull request at a time

    def found(row, what):
        if row is None:
            raise HTTPException(404, f"{what} not found")
        return row

    def queue(pid: str) -> dict:
        if store.waiting() >= MAX_WAITING:
            raise HTTPException(429, "Too many scans are waiting. Try again in a few minutes")
        run = store.add_run(pid)
        worker.wake()
        return run

    @api.get("/settings")
    def settings():
        return {"can_open_pull_requests": bool(github.token)}

    @api.get("/projects")
    def projects():
        return store.projects()

    @api.post("/projects", status_code=201)
    def add_project(body: NewProject):
        try:
            owner, name = parse_repo(body.url)
        except GitHubError as exc:
            raise HTTPException(422, str(exc)) from None
        project = store.add_project(owner, name)
        return {**project, "latest": queue(project["id"])}

    @api.get("/projects/{pid}")
    def project(pid: str):
        return {**found(store.project(pid), "Project"), "runs": store.runs(pid)}

    @api.delete("/projects/{pid}", status_code=204)
    def delete_project(pid: str):
        if not store.delete_project(pid):
            raise HTTPException(404, "Project not found")

    @api.post("/projects/{pid}/runs", status_code=201)
    def add_run(pid: str):
        found(store.project(pid), "Project")
        return queue(pid)

    @api.get("/runs/{rid}")
    def run(rid: str):
        return found(store.run(rid), "Scan")

    @api.get("/runs/{rid}/findings")
    def findings(rid: str):
        found(store.run(rid), "Scan")
        return store.findings(rid)

    def load(fid: str):
        finding = found(store.finding(fid), "Finding")
        run = store.run(finding["run_id"])
        return finding, run, store.project(run["project_id"])

    @api.get("/findings/{fid}")
    def finding(fid: str):
        f, r, p = load(fid)
        f.pop("fingerprint")
        if f["fix"]:
            f["fix"].pop("code", None)
        return {**f, "project": p, "run": r}

    @api.post("/findings/{fid}/fix")
    def make_fix(fid: str):
        """Fix this finding and scan the whole project again with the fix. Nothing is run or sent anywhere."""
        f, r, _ = load(fid)
        if not f["fix"]:
            sources = store.sources(r["id"])
            if sources is None:
                raise HTTPException(409, "A newer scan exists. Open this finding there to fix it")
            with busy:
                try:
                    f["fix"] = jobs.isolated(jobs.fix, sources, f["path"], f["type"], f["line"])
                except jobs.JobFailed as exc:
                    raise HTTPException(503, str(exc)) from None
            store.save_fix(fid, f["fix"])
        f["fix"].pop("code", None)
        return f["fix"]

    @api.post("/findings/{fid}/pull-request", status_code=201)
    def pull_request(fid: str):
        """Open a pull request with the fix on GitHub."""
        if not github.token:
            raise HTTPException(403, "This server has no GitHub access token, so it cannot open pull requests")
        with busy:
            f, r, p = load(fid)
            if f["pull_request"]:
                return {"url": f["pull_request"]}
            if not f["fix"] or f["fix"]["status"] != "CHECKED":
                raise HTTPException(409, "There is no checked fix for this finding")
            title = f"Fix {f['type']} in {os.path.basename(f['path'])}"
            try:
                url = github.open_pull_request(
                    p["owner"], p["name"], base=r["branch"], sha=r["sha"], path=f["path"], content=f["fix"]["code"],
                    branch=f"aiverify/fix-{f['type'].lower()}-{secrets.token_hex(4)}", title=title,
                    body=describe(f))
            except GitHubError as exc:
                raise HTTPException(502, str(exc)) from None
            store.save_pull_request(fid, url)
            return {"url": url}

    return api


def describe(f: dict) -> str:
    refs = "\n".join(f"- [{r['source']}]({r['url']})" for r in f["detail"]["explanation"].get("references", []))
    path = " → ".join(f"`{step}`" for step in f["detail"]["exploitability"].get("attack_path", []))
    return (f"**{f['message']}** ({f['cwe'] or f['type']}, `{f['path']}` line {f['line']})\n\n"
            + (f"Path of the input: {path}\n\n" if path else "")
            + "This fix was written by a rule. The project was scanned again with it: the finding is gone and no new one "
              "appeared. **The code was not run, so please review it and run your tests before merging.**\n\n"
            + (f"**Before merging:** {f['fix']['caution']}\n\n" if f["fix"].get("caution") else "")
            + (f"References:\n{refs}\n\n" if refs else "") + "Opened with aiverify.")
