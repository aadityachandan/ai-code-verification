import { useState } from "react";
import { ApiError, call, type ProjectSummary } from "./api";
import { active, Counts, Page, Problem, RunState, useApi, when } from "./parts";

export function Projects() {
  const { data, error } = useApi<ProjectSummary[]>("/projects", (all) => all.some((p) => active(p.latest)));
  const [url, setUrl] = useState("");
  const [failed, setFailed] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);

  async function add() {
    setBusy(true);
    setFailed(null);
    try {
      const project = await call<ProjectSummary>("/projects", "POST", { url });
      location.hash = `#/projects/${project.id}`;
    } catch (e) {
      setFailed(e as ApiError);
      setBusy(false);
    }
  }

  if (error && !data) return <Page><Problem error={error} /></Page>;
  return (
    <Page>
      <h1>Projects</h1>
      <form className="add" onSubmit={(e) => { e.preventDefault(); add(); }}>
        <label htmlFor="url">GitHub repository</label>
        <div className="row">
          <input id="url" value={url} placeholder="https://github.com/owner/name" onChange={(e) => setUrl(e.target.value)} />
          <button className="primary" disabled={busy || !url.trim()}>Scan</button>
        </div>
        <p className="hint">Python code is downloaded and read, never run. Test folders are skipped.</p>
        {failed && <p className="problem" role="alert">{failed.message}</p>}
      </form>
      {data?.length === 0 && <p className="empty">No projects yet. Paste a repository address above to scan your first one.</p>}
      <ul className="cards">
        {data?.map((p) => (
          <li key={p.id}>
            <a href={`#/projects/${p.id}`} className="card">
              <strong>{p.owner}/{p.name}</strong>
              {p.latest && p.latest.status !== "done" && <RunState run={p.latest} />}
              {p.result && <Counts run={p.result} />}
              {p.result && <small>Scanned {when(p.result.created_at)}</small>}
            </a>
          </li>
        ))}
      </ul>
    </Page>
  );
}
