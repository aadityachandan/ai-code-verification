export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

export interface Run {
  id: string;
  project_id: string;
  created_at: string;
  finished_at: string | null;
  status: "queued" | "running" | "done" | "failed";
  step: string | null;
  error: string | null;
  branch: string | null;
  sha: string | null;
  files: number | null;
  lines: number | null;
  critical: number | null;
  high: number | null;
  medium: number | null;
  low: number | null;
  new: number | null;
  gone: number | null;
}

export interface Project {
  id: string;
  owner: string;
  name: string;
}

export interface ProjectSummary extends Project {
  latest: Run | null;
  result: Run | null;
}

export interface Finding {
  id: string;
  path: string;
  line: number;
  type: string;
  severity: Severity;
  score: number;
  message: string;
  cwe: string | null;
  is_new: number;
  pull_request: string | null;
}

export interface Fix {
  status: "CHECKED" | "REJECTED" | "NO_RULE";
  reason?: string;
  caution?: string | null;
  diff?: string;
}

export interface FindingDetail extends Finding {
  project: Project;
  run: Run;
  fix: Fix | null;
  detail: {
    snippet: { start: number; lines: string[] };
    hint: string;
    sources: string[];
    sink: string | null;
    exploitability: { score: number; label: string; rationale: string[]; attack_path: string[] };
    explanation: { text: string; references: { n: number; source: string; url: string }[] };
  };
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

const KEY = "aiverify-key";
export const saveKey = (key: string) => sessionStorage.setItem(KEY, key);

export async function call<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  const key = sessionStorage.getItem(KEY);
  let response: Response;
  try {
    response = await fetch(`/api${path}`, {
      method,
      headers: { ...(key ? { "X-API-Key": key } : {}), ...(body ? { "Content-Type": "application/json" } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(0, "The server cannot be reached.");
  }
  if (!response.ok) {
    const detail = await response.json().then((d) => d.detail, () => null);
    throw new ApiError(response.status, typeof detail === "string" ? detail : `The server answered ${response.status}.`);
  }
  return response.status === 204 ? (undefined as T) : response.json();
}
