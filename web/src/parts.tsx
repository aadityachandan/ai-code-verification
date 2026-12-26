import { useCallback, useEffect, useState, type ReactNode } from "react";
import { ApiError, call, saveKey, SEVERITIES, type Run, type Severity } from "./api";

/** Loads a path, and again every `every` ms while `again(data)` holds. */
export function useApi<T>(path: string | null, again?: (data: T) => boolean) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [turn, setTurn] = useState(0);
  const reload = useCallback(() => setTurn((n) => n + 1), []);
  useEffect(() => setData(null), [path]);
  useEffect(() => {
    if (!path) return;
    let live = true;
    let timer = 0;
    call<T>(path).then(
      (d) => {
        if (!live) return;
        setData(d);
        setError(null);
        if (again?.(d)) timer = window.setTimeout(reload, 1200);
      },
      (e) => live && setError(e),
    );
    return () => {
      live = false;
      clearTimeout(timer);
    };
    // `again` is a fresh function on every render and only reads its argument
    // eslint-disable-next-line
  }, [path, turn]);
  return { data, error, reload };
}

export function Problem({ error }: { error: ApiError }) {
  const [key, setKey] = useState("");
  if (error.status !== 401) return <p className="problem" role="alert">{error.message}</p>;
  return (
    <form className="panel narrow" onSubmit={(e) => { e.preventDefault(); saveKey(key); location.reload(); }}>
      <h1>Enter the access key</h1>
      <p>This server is protected. The key is the value of <code>AIVERIFY_API_KEY</code> on the server, and is kept only until you close this tab.</p>
      <label htmlFor="key">Access key</label>
      <div className="row">
        <input id="key" type="password" autoComplete="off" autoFocus value={key} onChange={(e) => setKey(e.target.value)} />
        <button className="primary" disabled={!key}>Continue</button>
      </div>
    </form>
  );
}

export function Badge({ severity }: { severity: Severity }) {
  return <span className={`badge ${severity.toLowerCase()}`}>{severity.toLowerCase()}</span>;
}

export const count = (run: Run, s: Severity) => run[s.toLowerCase() as "critical" | "high" | "medium" | "low"] ?? 0;

export function Counts({ run }: { run: Run }) {
  return (
    <span className="counts">
      {SEVERITIES.slice(0, 3).map((s) => (
        <span key={s} className={count(run, s) ? "" : "zero"}>
          <i className={`dot ${s.toLowerCase()}`} />{count(run, s)} {s.toLowerCase()}
        </span>
      ))}
    </span>
  );
}

export const active = (run: Run | null | undefined) => run?.status === "queued" || run?.status === "running";

export function RunState({ run }: { run: Run }) {
  if (run.status === "failed") return <p className="problem" role="alert">Last scan failed: {run.error}.</p>;
  if (!active(run)) return null;
  return (
    <p className="working" role="status">
      <span className="spinner" />
      {run.status === "queued" ? "Waiting for other scans to finish" : run.step ?? "Starting"}
      {run.files ? ` (${run.files.toLocaleString()} files, ${run.lines?.toLocaleString()} lines)` : ""}
    </p>
  );
}

export function when(iso: string) {
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function Page({ crumbs, children }: { crumbs?: ReactNode; children: ReactNode }) {
  return (
    <>
      <header>
        <a href="#/" className="brand">aiverify</a>
        <nav aria-label="Breadcrumb">{crumbs}</nav>
        <a href="/docs" className="right">API</a>
      </header>
      <main>{children}</main>
    </>
  );
}

export function Code({ start, lines, mark }: { start: number; lines: string[]; mark: number }) {
  return (
    <pre className="code" tabIndex={0}>
      {lines.map((text, i) => (
        <div key={i} className={start + i === mark ? "mark" : ""}>
          <span className="no">{start + i}</span>{text || " "}
        </div>
      ))}
    </pre>
  );
}

export function Diff({ text }: { text: string }) {
  const lines = text.split("\n").filter((l, i, all) => !(i === all.length - 1 && l === "") && !/^(---|\+\+\+) /.test(l));
  return (
    <pre className="code" tabIndex={0}>
      {lines.map((l, i) => (
        <div key={i} className={l[0] === "+" ? "added" : l[0] === "-" ? "removed" : l.startsWith("@@") ? "hunk" : ""}>{l || " "}</div>
      ))}
    </pre>
  );
}
