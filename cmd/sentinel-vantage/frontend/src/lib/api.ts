// The UI talks to the Go core over plain HTTP + SSE, never Wails bindings alone,
// so the same screens run in a Chromium tab at localhost:7710 (see the design
// doc: Linux WebKitGTK fallback and smooth demo recording).

export type App = {
  id: string
  name: string
  kind: 'url' | 'folder'
  target: string
  addedAt: string
  protections?: string[]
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

const CORE = '' // same origin when served by the core, proxied in `wails dev`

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
  health: () => request<{ ok: boolean; version?: string }>('/api/healthz'),
  listApps: () => request<App[]>('/api/apps'),
  addApp: (input: { name: string; kind: 'url' | 'folder'; target: string }) =>
    request<App>('/api/apps', { method: 'POST', body: JSON.stringify(input) }),
  removeApp: (id: string) => request<void>(`/api/apps/${id}`, { method: 'DELETE' }),
}

export function eventsURL() {
  return `${CORE}/api/events`
}
