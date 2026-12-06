// The UI talks to the Go core over plain HTTP + SSE, never Wails bindings alone,
// so the same screens run in a Chromium tab at localhost:7710 (see the design
// doc: Linux WebKitGTK fallback and smooth demo recording).
//
// The core listens on :7710 and also serves this UI from there. Inside the Wails
// window the UI comes from the app's own asset handler, so requests have to use
// the absolute core origin; the core's CORS guard allows wails://wails and the
// localhost dev origins.
//
// Use 127.0.0.1, not localhost: the core binds IPv4 only, and WKWebView resolves
// localhost to ::1 first, where nothing is listening.

export const CORE = 'http://127.0.0.1:7710'

/** Shape of an app as internal/store returns it. */
export type CoreApp = {
  id: number
  name: string
  kind: 'web' | 'desktop'
  root?: string
  url?: string
  created: string
}

/** One leak, per the WORKFLOW.md finding contract. */
export type Finding = {
  id: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  category:
    | 'secret'
    | 'logic_in_client'
    | 'sourcemap'
    | 'endpoint_map'
    | 'prompt_leak'
    | 'debug_artifact'
  location: { url?: string; file?: string; line?: number }
  evidence: string
  why: string
  fix: string
  autofix: boolean
}

export type ScanReport = {
  target: string
  kind: 'url' | 'folder'
  score: number
  findings: Finding[]
  scannedAt: string
  files: number
  bytes: number
  duration: number
  notes?: string[]
}

/** A patch Dragnet built for one finding, not yet written to disk. */
export type FixPreview = {
  findingId: string
  title: string
  /** The core's own fix kind (e.g. the strategy it picked). Treat as opaque. */
  kind: string
  path: string
  files: string[]
  diff: string
}

/** What POST /api/dragnet/fix/apply reports after writing the patch. */
export type ApplyResult = {
  applied: boolean
  path: string
  /** Present only when the patch was committed on a branch of its own. */
  branch?: string
  /** The branch the user was on; the review diff is `from..branch`. */
  from?: string
}

export type CoreEvent = {
  ts: string
  session: string
  kind: string
  path?: string
  risk?: number
  level?: number
  reason?: string
}

/** One Perimeter session, as the core's admin proxy returns it. */
export type PerimeterSession = {
  id: string
  first_seen: string
  last_seen: string
  requests: number
  risk: number
  level: number
  reason: string
  latency_ms: number | null
  ua: string
  history: number[]
  features: Record<string, number>
  /** Why the session is flagged, e.g. "webdriver", "no_js", "shield:sqli". */
  signals: string[]
}

/** The admin snapshot: absorbed/blocked counts plus active sessions. */
export type PerimeterSnapshot = {
  absorbed: number
  /** Requests the shield refused outright since Perimeter started. */
  blocked: number
  sessions: PerimeterSession[]
}

/** One redacted chunk, exactly as a cloud call would receive it. */
export type ConsentChunk = {
  index: number
  /** 1-based first and last source line, inclusive. */
  line: number
  endLine: number
  text: string
}

/**
 * What POST /api/dragnet/consent returns before any body reaches a provider.
 * `local` means nothing leaves the machine, so there is nothing to approve.
 */
export type Consent = {
  chunks: ConsentChunk[]
  redactions: number
  local: boolean
}

export class CoreError extends Error {
  status: number
  constructor(status: number, message: string, path: string) {
    super(message || `${path} -> ${status}`)
    this.status = status
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(CORE + path, {
    headers: { 'Content-Type': 'application/json' },
    ...init,
  })
  if (!res.ok) {
    const body = await res.json().catch(() => ({ error: res.statusText }))
    throw new CoreError(res.status, body.error ?? res.statusText, path)
  }
  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

export const api = {
  health: () => request<{ ok: boolean; version?: string }>('/api/health'),
  listApps: () => request<CoreApp[]>('/api/apps'),
  addApp: (input: { name: string; kind: 'web' | 'desktop'; url?: string; root?: string }) =>
    request<CoreApp>('/api/apps', { method: 'POST', body: JSON.stringify(input) }),
  removeApp: (id: number) => request<void>(`/api/apps/${id}`, { method: 'DELETE' }),
  scan: (appId: number, opts?: { ai?: boolean; consent?: boolean }) =>
    request<ScanReport>('/api/dragnet/scan', {
      method: 'POST',
      body: JSON.stringify({ appId, ...opts }),
    }),
  /** The redacted bodies a cloud scan would send. No model call. */
  consent: (appId: number) =>
    request<Consent>('/api/dragnet/consent', { method: 'POST', body: JSON.stringify({ appId }) }),
  report: (appId: number) => request<ScanReport>(`/api/dragnet/report?appId=${appId}`),
  // A core built before these routes existed answers 404 (and an unfinished one
  // 501); request() turns both into a CoreError, and Dragnet.tsx shows it inline.
  fixPreview: (appId: number, findingId: string) =>
    request<FixPreview>('/api/dragnet/fix/preview', {
      method: 'POST',
      body: JSON.stringify({ appId, findingId }),
    }),
  fixApply: (appId: number, findingId: string, opts?: { branch?: boolean }) =>
    request<ApplyResult>('/api/dragnet/fix/apply', {
      method: 'POST',
      body: JSON.stringify({ appId, findingId, ...opts }),
    }),
  perimeterSessions: () => request<PerimeterSnapshot>('/api/perimeter/sessions'),
  /**
   * Clear one session's ladder state, signals and window; 404 if it is gone.
   * `scope: 'ip'` also releases the session's address-wide state (record set,
   * cookie-less counters and record pin). The core answers 204 when nothing remains,
   * or 200 `{ipPinned: true}` when the address is still pinned without it.
   */
  resetSession: (id: string, scope?: 'ip') =>
    request<{ ipPinned?: boolean } | undefined>(
      `/api/perimeter/sessions/${encodeURIComponent(id)}/reset${scope === 'ip' ? '?scope=ip' : ''}`,
      { method: 'POST', body: '{}' },
    ),
}

export function eventsURL(path = '/api/events') {
  return `${CORE}${path}`
}
