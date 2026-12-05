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

export type CoreEvent = {
  ts: string
  session: string
  kind: string
  path?: string
  risk?: number
  level?: number
  reason?: string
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
  scan: (appId: number) =>
    request<ScanReport>('/api/dragnet/scan', { method: 'POST', body: JSON.stringify({ appId }) }),
  report: (appId: number) => request<ScanReport>(`/api/dragnet/report?appId=${appId}`),
}

export function eventsURL() {
  return `${CORE}/api/events`
}
