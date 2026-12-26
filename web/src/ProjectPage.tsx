import { useMemo, useState } from "react";
import { ApiError, call, SEVERITIES, type Finding, type Project, type Run, type Severity } from "./api";
import { active, Badge, count, Page, Problem, RunState, useApi, when } from "./parts";

export function ProjectPage({ id }: { id: string }) {
  const { data, error, reload } = useApi<Project & { runs: Run[] }>(`/projects/${id}`, (p) => active(p.runs[0]));
  const [failed, setFailed] = useState<ApiError | null>(null);
  const done = data?.runs.filter((r) => r.status === "done") ?? [];
  const last = done[0];

  const act = (work: Promise<unknown>, then: () => void) => work.then(then, setFailed);

  if (error && !data) return <Page><Problem error={error} /></Page>;
  if (!data) return <Page><p className="hint">Loading</p></Page>;
  const title = `${data.owner}/${data.name}`;
  return (
    <Page crumbs={<span>{title}</span>}>
      <div className="title">
        <h1>{title}</h1>
        <button onClick={() => confirm(`Delete ${title} and its scan history from aiverify? The repository on GitHub is not touched.`)
          && act(call(`/projects/${id}`, "DELETE"), () => (location.hash = "#/"))}>Delete</button>
        <button className="primary" disabled={active(data.runs[0])}
          onClick={() => { setFailed(null); act(call(`/projects/${id}/runs`, "POST"), reload); }}>Scan again</button>
      </div>
      {last && (
        <p className="hint">
          {last.branch} at <a href={`https://github.com/${title}/commit/${last.sha}`}>{last.sha?.slice(0, 7)}</a>, {" "}
          {last.files?.toLocaleString()} files, {last.lines?.toLocaleString()} lines, scanned {when(last.created_at)}
        </p>
      )}
      {failed && <p className="problem" role="alert">{failed.message}</p>}
      {data.runs[0] && <RunState run={data.runs[0]} />}
      {last && (
        <>
          <section className="overview">
            <dl className="totals">
              {SEVERITIES.map((s) => (
                <div key={s}><dt><i className={`dot ${s.toLowerCase()}`} />{s.toLowerCase()}</dt><dd>{count(last, s)}</dd></div>
              ))}
            </dl>
            <Trend runs={done} />
          </section>
          <Findings run={last} />
        </>
      )}
    </Page>
  );
}

/** Findings per scan, oldest on the left. Low severity is left out: it is mostly style. */
function Trend({ runs }: { runs: Run[] }) {
  const shown = runs.slice(0, 20).reverse();
  const last = runs[0];
  const kinds: Severity[] = ["MEDIUM", "HIGH", "CRITICAL"];
  const total = (r: Run) => kinds.reduce((n, s) => n + count(r, s), 0);
  const top = Math.max(1, ...shown.map(total));
  if (shown.length < 2 || !last) return <p className="hint trend">Scan again after a change to see how the findings develop.</p>;
  return (
    <figure className="trend">
      <figcaption>
        Last {shown.length} scans. Since the previous one: <b>{last.new} new</b>, <b>{last.gone} gone</b>
      </figcaption>
      <div className="bars">
        {shown.map((r) => (
          <div key={r.id} className="bar" tabIndex={0} role="img"
            aria-label={`${when(r.created_at)}: ${kinds.map((s) => `${count(r, s)} ${s.toLowerCase()}`).join(", ")}`}>
            {kinds.map((s) => <i key={s} className={s.toLowerCase()} style={{ height: `${(count(r, s) / top) * 100}%` }} />)}
            <span className="tip">{when(r.created_at)}<br />{[...kinds].reverse().map((s) => `${count(r, s)} ${s.toLowerCase()}`).join(", ")}</span>
          </div>
        ))}
      </div>
    </figure>
  );
}

const STEP = 100;

function Findings({ run }: { run: Run }) {
  const { data, error } = useApi<Finding[]>(`/runs/${run.id}/findings`);
  const [levels, setLevels] = useState<Severity[]>(["CRITICAL", "HIGH", "MEDIUM"]);
  const [text, setText] = useState("");
  const [onlyNew, setOnlyNew] = useState(false);
  const [limit, setLimit] = useState(STEP);
  const shown = useMemo(() => {
    const q = text.trim().toLowerCase();
    return data?.filter((f) => levels.includes(f.severity) && (!onlyNew || f.is_new)
      && (!q || `${f.path} ${f.type} ${f.message} ${f.cwe}`.toLowerCase().includes(q))) ?? [];
  }, [data, levels, text, onlyNew]);

  if (error) return <Problem error={error} />;
  if (!data) return <p className="hint">Loading findings</p>;
  return (
    <section>
      <div className="filters">
        <h2>Findings</h2>
        <div role="group" aria-label="Severity" className="toggles">
          {SEVERITIES.map((s) => (
            <button key={s} aria-pressed={levels.includes(s)}
              onClick={() => setLevels(levels.includes(s) ? levels.filter((l) => l !== s) : [...levels, s])}>
              {s.toLowerCase()}
            </button>
          ))}
        </div>
        {run.new !== null && <label className="check"><input type="checkbox" checked={onlyNew} onChange={(e) => setOnlyNew(e.target.checked)} />New only</label>}
        <input type="search" aria-label="Filter by file, type or text" placeholder="File, type or text" value={text} onChange={(e) => setText(e.target.value)} />
      </div>
      {shown.length === 0
        ? <p className="empty">{data.length ? "No findings match these filters." : "No findings. The scanner knows a limited set of problems, so this does not prove the code is safe."}</p>
        : (
          <table>
            <thead><tr><th>Severity</th><th>Problem</th><th>Where</th><th className="num">Exploitability</th></tr></thead>
            <tbody>
              {shown.slice(0, limit).map((f) => (
                <tr key={f.id}>
                  <td><Badge severity={f.severity} /></td>
                  <td>
                    <a href={`#/findings/${f.id}`}>{f.message}</a>
                    <small>{f.type}{f.cwe ? `, ${f.cwe}` : ""}{f.is_new ? <b className="new">new</b> : null}{f.pull_request ? <b className="new">pull request open</b> : null}</small>
                  </td>
                  <td className="path">{f.path}:{f.line}</td>
                  <td className="num">{f.score.toFixed(1)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      {shown.length > limit && <button onClick={() => setLimit(limit + STEP)}>Show {Math.min(STEP, shown.length - limit)} more of {shown.length}</button>}
    </section>
  );
}
