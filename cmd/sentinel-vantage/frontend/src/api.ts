// Core API base URL: the local Vantage daemon, overridable at build time.
export const API = import.meta.env.VITE_SENTINEL_API ?? "http://127.0.0.1:7710"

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

export function subscribeEvents(onEvent: (e: SentinelEvent) => void): () => void {
    const src = new EventSource(`${API}/api/events`)
    src.onmessage = (msg) => {
        try {
            onEvent(JSON.parse(msg.data) as SentinelEvent)
        } catch {
            // ignore malformed frames
        }
    }
    return () => src.close()
}
