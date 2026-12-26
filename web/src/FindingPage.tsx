import { useState } from "react";
import { ApiError, call, type FindingDetail, type Fix } from "./api";
import { Badge, Code, Diff, Page, Problem, useApi } from "./parts";

export function FindingPage({ id }: { id: string }) {
  const { data: f, error } = useApi<FindingDetail>(`/findings/${id}`);
  if (error) return <Page><Problem error={error} /></Page>;
  if (!f) return <Page><p className="hint">Loading</p></Page>;
  const repo = `${f.project.owner}/${f.project.name}`;
  const { snippet, exploitability, explanation } = f.detail;
  return (
    <Page crumbs={<><a href={`#/projects/${f.project.id}`}>{repo}</a><span>{f.type}</span></>}>
      <p className="over"><Badge severity={f.severity} /> {f.type}{f.cwe ? `, ${f.cwe}` : ""}</p>
      <h1>{f.message}</h1>
      <p className="path">
        <a href={`https://github.com/${repo}/blob/${f.run.sha}/${f.path.split("/").map(encodeURIComponent).join("/")}#L${f.line}`}>{f.path}:{f.line}</a>
      </p>
      <Code start={snippet.start} lines={snippet.lines} mark={f.line} />

      {exploitability.attack_path.length > 1 && (
        <section>
          <h2>How the input gets there</h2>
          <ol className="flow">{exploitability.attack_path.map((s, i) => <li key={i}><code>{s}</code></li>)}</ol>
        </section>
      )}
      <FixPanel finding={f} repo={repo} />
      <div className="columns">
        <section>
          <h2>Why it matters</h2>
          <p>{explanation.text}</p>
          <ul className="refs">{explanation.references.map((r) => <li key={r.n}>[{r.n}] <a href={r.url}>{r.source}</a></li>)}</ul>
        </section>
        <section>
          <h2>Exploitability {exploitability.score.toFixed(1)} of 10</h2>
          <p className="hint">{exploitability.label}</p>
          <ul>{exploitability.rationale.map((r, i) => <li key={i}>{r}</li>)}</ul>
        </section>
      </div>
    </Page>
  );
}

function FixPanel({ finding: f, repo }: { finding: FindingDetail; repo: string }) {
  const settings = useApi<{ can_open_pull_requests: boolean }>("/settings");
  const [fix, setFix] = useState<Fix | null>(f.fix);
  const [pull, setPull] = useState(f.pull_request);
  const [busy, setBusy] = useState("");
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  async function work<T>(label: string, path: string, done: (r: T) => void) {
    setBusy(label);
    setError(null);
    try {
      done(await call<T>(`/findings/${f.id}/${path}`, "POST"));
    } catch (e) {
      setError(e as ApiError);
    }
    setBusy("");
    setAsking(false);
  }

  return (
    <section className="panel">
      <h2>Fix</h2>
      {!fix && (
        <>
          <p>{f.detail.hint}</p>
          <button className="primary" disabled={!!busy} onClick={() => work<Fix>("Writing the fix and scanning the project again", "fix", setFix)}>Write a fix</button>
        </>
      )}
      {fix && fix.status !== "CHECKED" && <><p><b>No fix to offer.</b> {fix.reason}.</p><p>{f.detail.hint}</p></>}
      {fix?.status === "CHECKED" && (
        <>
          <p>The project was scanned again with this change: the finding is gone and no new one appeared. The code was not run, so run your tests before merging.</p>
          {fix.caution && <p className="caution"><b>Before merging:</b> {fix.caution}</p>}
          {fix.diff && <Diff text={fix.diff} />}
          {pull ? <p><a href={pull}>View the pull request</a></p>
            : settings.data?.can_open_pull_requests
              ? asking
                ? (
                  <div className="ask" role="alertdialog" aria-label="Open a pull request">
                    <p>This creates a branch and a pull request on <b>{repo}</b> that others can see.</p>
                    <button onClick={() => setAsking(false)} disabled={!!busy}>Cancel</button>
                    <button className="primary" disabled={!!busy} onClick={() => work<{ url: string }>("Opening the pull request", "pull-request", (r) => setPull(r.url))}>Open pull request</button>
                  </div>
                )
                : <button className="primary" onClick={() => setAsking(true)}>Open pull request</button>
              : settings.data && <p className="hint">To open pull requests from here, start the server with a GitHub access token.</p>}
        </>
      )}
      {busy && <p className="working" role="status"><span className="spinner" />{busy}</p>}
      {error && <p className="problem" role="alert">{error.message}</p>}
    </section>
  );
}
