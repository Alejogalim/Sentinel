// Core API base URL: the local Vantage daemon, overridable at build time.
export const API = import.meta.env.DEV
    ? ""
    : (import.meta.env.VITE_SENTINEL_API ?? "http://127.0.0.1:7710")

export interface App {
    id: number
    name: string
    kind: "web" | "desktop"
    root?: string
    url?: string
    created: string
}

export type SentinelEventKind =
    | "request"
    | "score"
    | "ladder"
    | "decoy_hit"
    | "canary_served"
    | "tarpit"

export interface SentinelEvent {
    ts: string
    session: string
    kind: SentinelEventKind
    path?: string
    risk: number
    level: number
    reason?: string
}

/** One Perimeter session as returned by GET /api/perimeter/sessions. */
export interface PerimeterSession {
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
}

/** The admin snapshot: absorbed count plus active sessions. */
export interface PerimeterSnapshot {
    absorbed: number
    sessions: PerimeterSession[]
}

/** The response ladder toggles. */
export interface PerimeterLadder {
    decoy_links: boolean
    maze: boolean
    tarpit: boolean
}

/** Perimeter's configuration, as returned by GET /api/perimeter/config. */
export interface PerimeterConfig {
    listen: string
    upstream: string
    admin: string
    thresholds: [number, number, number]
    ladder: PerimeterLadder
    maze_bundle: string
}

async function errorMessage(res: Response): Promise<string> {
    try {
        const body = await res.json()
        if (body && typeof body.error === "string") return body.error
    } catch {
        // body was not JSON
    }
    return `HTTP ${res.status}`
}

export async function getJSON<T>(path: string): Promise<T> {
    const res = await fetch(`${API}${path}`)
    if (!res.ok) throw new Error(await errorMessage(res))
    return (await res.json()) as T
}

export async function postJSON<T>(path: string, body: unknown): Promise<T> {
    const res = await fetch(`${API}${path}`, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(body),
    })
    if (!res.ok) throw new Error(await errorMessage(res))
    return (await res.json()) as T
}

export async function putJSON<T>(path: string, body: unknown): Promise<T> {
    const res = await fetch(`${API}${path}`, {
        method: "PUT",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(body),
    })
    if (!res.ok) throw new Error(await errorMessage(res))
    return (await res.json()) as T
}

const EVENT_RECONNECT_MS = 3000

export function subscribeEvents(onEvent: (e: SentinelEvent) => void, path = "/api/events"): () => void {
    let src: EventSource | null = null
    let timer: number | null = null
    let closed = false

    const connect = () => {
        if (closed) return
        const es = new EventSource(`${API}${path}`)
        src = es
        es.onmessage = (msg) => {
            try {
                onEvent(JSON.parse(msg.data) as SentinelEvent)
            } catch {
                // ignore malformed frames
            }
        }
        es.onerror = () => {
            // EventSource only auto-retries transient drops; a non-200 on the
            // first connection (e.g. proxy 502 while Perimeter is offline) puts
            // it in CLOSED and it never comes back. Rebuild it ourselves.
            if (closed) return
            if (es.readyState === EventSource.CLOSED) {
                es.close()
                if (src === es) src = null
                if (timer === null) {
                    timer = window.setTimeout(() => {
                        timer = null
                        connect()
                    }, EVENT_RECONNECT_MS)
                }
            }
        }
    }

    connect()

    return () => {
        closed = true
        if (timer !== null) {
            window.clearTimeout(timer)
            timer = null
        }
        if (src !== null) {
            src.close()
            src = null
        }
    }
}
