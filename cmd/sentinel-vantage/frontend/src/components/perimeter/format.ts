/** Shared formatting and state wording for the Perimeter screen. */

/** A client id is 16 hex characters: enough to recognise, short enough for a row. */
export function shortId(id: string): string {
  if (!id) return '—'
  return id.length <= 8 ? id : `…${id.slice(-6)}`
}

/** "3s", "12m", "5h": how long ago a timestamp was. */
export function ago(iso: string): string {
  if (!iso) return '—'
  const ms = Date.now() - new Date(iso).getTime()
  if (!Number.isFinite(ms)) return '—'
  const s = Math.max(0, Math.round(ms / 1000))
  if (s < 60) return `${s}s`
  const m = Math.round(s / 60)
  if (m < 60) return `${m}m`
  const h = Math.round(m / 60)
  if (h < 48) return `${h}h`
  return `${Math.round(h / 24)}d`
}

/** The wall clock of an event, HH:MM:SS. */
export function clock(ts: string): string {
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return '--:--:--'
  return d.toLocaleTimeString([], { hour12: false })
}

/** A date a person reads: "Dec 9, 14:03". */
export function dateTime(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  })
}

export function num(n: number): string {
  return Number.isFinite(n) ? n.toLocaleString() : '—'
}

/** Milliseconds as "1.4 s". */
export function duration(ms: number): string {
  if (!Number.isFinite(ms)) return '—'
  if (ms < 1000) return `${Math.round(ms)} ms`
  return `${(ms / 1000).toFixed(1)} s`
}

/** Records against the limit that applies to this client, never above 100 %. */
export function budgetPct(records: number, budget: number): number {
  if (!Number.isFinite(records) || !Number.isFinite(budget) || budget <= 0) return 0
  return Math.min(100, Math.max(0, (records / budget) * 100))
}

/** One plain sentence for an error the core or gateway answered. */
export function problemOf(e: unknown): string {
  if (e instanceof Error) {
    const said = e.message.trim()
    if (said) return said
  }
  return 'The core did not answer.'
}
