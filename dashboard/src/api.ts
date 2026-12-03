// Types mirror src/autosp/dashboard/view.py. The data API is read-only: GET only.

export type Tone = 'ok' | 'bad' | 'wait' | 'idle';
export type OutcomeKey =
  | 'review' | 'merged' | 'escalated' | 'inconclusive' | 'rejected' | 'rolled-back'
  | 'interrupted' | 'cancelled' | 'running' | 'suppressed' | 'not-run';
export type VariantResult = 'held' | 'breached' | 'mixed' | 'not-run';

export interface AssessmentSummary {
  id: string;
  project: string;
  created_at: string;
  findings: number;
}

export interface Gate {
  key: string;
  name: string;
  title: string;
  status: 'pass' | 'fail' | 'inconclusive' | 'n/a' | string;
  outcome: string;
  details: string[];
}

export interface Variants {
  expected: number;
  ran: number;
  failures: number;
  errors: number;
  rule: string | null;
  status: string;
  result: VariantResult;
  payloads: string[];
  corpus_version: string | null;
  corpus_current: string;
  corpus_matches: boolean;
}

export interface Finding {
  id: string;
  title: string;
  category: string;
  class_name: string;
  location: string;
  severity: string;
  source_tool: string;
  status: string;
  job: { id: string; state: string; verification: string | null; attempts: number } | null;
  outcome: { key: OutcomeKey; label: string; tone: Tone; needs_you: boolean; reason: string };
  gates: Gate[];
  variants: Variants;
  profile: string | null;
  patch_sha256: string | null;
  red_test_sha256: string | null;
  verified_at: string | null;
  upgrade: { package: string; from: string; to: string; major_jump?: number } | null;
  record_source: string | null;
  pull_request: { url: string; repo: string; number: number } | null;
  approvals: { approver: string; source: string; approved_at: string }[];
  cost: { total_usd: number; unpriced_entries: number } | null;
  audit: { seq: number; at: string; kind: string; hash: string }[];
  explain: { why: string; changed: string; next: string };
}

export interface AuditEntry {
  seq: number;
  at: string;
  kind: string;
  hash: string;
  finding_id: string | null;
}

export interface AssessmentView {
  assessment: { id: string; project: string; created_at: string };
  summary: { total: number; needs_you: number; by_outcome: Partial<Record<OutcomeKey, number>> };
  findings: Finding[];
  audit: AuditEntry[];
  integrity: { chain_ok?: boolean; chain_rows?: number; broken_at_seq?: number | null; reason?: string; chain_head_sha256?: string | null };
  limitations: string[];
  exported_at: string | null;
}

export class ApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

export interface Session {
  required: boolean;
  user: { login: string } | null;
}

/** Fired when the server answers 401: the session ended while the app was open. */
export const SIGNED_OUT_EVENT = 'autosp:signed-out';

async function get<T>(path: string, signal?: AbortSignal): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, { signal, headers: { Accept: 'application/json' } });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
    throw new ApiError(0, 'The dashboard server is not reachable. Is `python -m autosp dashboard` running?');
  }
  const body: unknown = await res.json().catch(() => null);
  if (!res.ok) {
    if (res.status === 401) dispatchEvent(new Event(SIGNED_OUT_EVENT));
    const message = body && typeof body === 'object' && 'error' in body ? String((body as { error: unknown }).error) : res.statusText;
    throw new ApiError(res.status, message);
  }
  return body as T;
}

/**
 * A static snapshot of the API, for sharing a preview without a server. `scripts/snapshot.mjs`
 * writes it into a separate build; the normal build never contains one.
 */
interface Snapshot { taken_at: string; assessments: AssessmentSummary[]; views: Record<string, AssessmentView> }
export const snapshot: Snapshot | undefined = (globalThis as { AUTOSP_SNAPSHOT?: Snapshot }).AUTOSP_SNAPSHOT;

export const api = {
  session: (signal?: AbortSignal): Promise<Session> => {
    const open: Session = { required: false, user: null };
    if (snapshot) return Promise.resolve(open);
    return get<Session>('/api/session', signal).catch((err: unknown) => {
      if (err instanceof ApiError && err.status === 404) return open;   // a server from before sign-in
      throw err;
    });
  },
  signOut: async () => {
    const res = await fetch('/auth/logout', { method: 'POST' });
    if (!res.ok) throw new ApiError(res.status, 'sign out failed');
  },
  assessments: (signal?: AbortSignal) =>
    snapshot ? Promise.resolve(snapshot.assessments)
      : get<{ assessments: AssessmentSummary[] }>('/api/assessments', signal).then((r) => r.assessments),
  assessment: (id: string, signal?: AbortSignal) => {
    if (!snapshot) return get<AssessmentView>(`/api/assessments/${encodeURIComponent(id)}`, signal);
    const view = snapshot.views[id];
    return view ? Promise.resolve(view) : Promise.reject(new ApiError(404, 'not in this snapshot'));
  }
};
