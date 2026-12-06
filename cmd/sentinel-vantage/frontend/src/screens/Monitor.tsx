import { useEffect, useState } from 'react'
import {
  API,
  getJSON,
  subscribeEvents,
  type PerimeterConfig,
  type PerimeterLadder,
  type PerimeterSession,
  type PerimeterSnapshot,
  type SentinelEvent,
} from '../api'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '../components/ui/dialog'
import { Badge } from '../components/ui/badge'
import { cn } from '../lib/utils'

// LEVEL_LABELS names the ladder levels, index = level.
const LEVEL_LABELS = ['Watching', 'Suspicious', 'Agent', 'Tarpit'] as const

// LEVEL_TONES keeps level colour and wording in step: colour is never the only
// signal, the label always says which level it is.
const LEVEL_TONES = [
  'border-seam text-ash',
  'border-gold/60 text-gold',
  'border-ember/70 text-ember',
  'border-ember text-ember',
] as const

// FEED_KINDS are the event kinds the Monitor shows in its live feed.
const FEED_KINDS: Record<string, true> = {
  ladder: true,
  score: true,
  decoy_hit: true,
  tarpit: true,
}

/** The app name the gateway's bundle belongs to, from its file name. */
function bundleName(path: string): string {
  const base = path.split('/').pop() ?? path
  return base.replace(/\.bundle\.json$/i, '')
}

// clampLevel folds an out-of-range level into 0..3.
function clampLevel(level: number): number {
  if (!Number.isFinite(level)) return 0
  return Math.min(Math.max(Math.trunc(level), 0), 3)
}

// fmtSeconds renders milliseconds as "x.x s", or an em dash when unknown.
function fmtSeconds(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return '—'
  return `${(ms / 1000).toFixed(1)} s`
}

// clock is the wall-clock time of an event, HH:MM:SS.
function clock(ts: string): string {
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return '--:--:--'
  return d.toLocaleTimeString([], { hour12: false })
}

// fastestDetection is the smallest known latency across sessions, or null.
function fastestDetection(sessions: PerimeterSession[]): number | null {
  let best: number | null = null
  for (const s of sessions) {
    if (s.latency_ms === null || !Number.isFinite(s.latency_ms)) continue
    if (best === null || s.latency_ms < best) best = s.latency_ms
  }
  return best
}

/** The gold scope. It sweeps slowly, and turns ember with a single pulse when
    agents are present. */
function WatchRing({ alert }: { alert: boolean }) {
  return (
    <svg
      className={cn('size-24 shrink-0', alert && 'watch-ring-alert')}
      width="96"
      height="96"
      viewBox="0 0 96 96"
      role="img"
      aria-label={alert ? 'Agents detected' : 'Watching for agents'}
    >
      <circle
        className={cn('fill-none stroke-[1.5]', alert ? 'stroke-ember' : 'stroke-seam')}
        cx="48"
        cy="48"
        r="44"
      />
      <defs>
        <radialGradient id="watch-sweep-gradient" cx="48" cy="48" r="42" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="currentColor" stopOpacity="0.04" />
          <stop offset="100%" stopColor="currentColor" stopOpacity="0.22" />
        </radialGradient>
      </defs>
      <circle className="fill-none stroke-raised stroke-1" cx="48" cy="48" r="34" />
      <g className={cn(alert ? 'stroke-ember' : 'stroke-gold-deep')} strokeWidth="1">
        <line x1="48" y1="5" x2="48" y2="11" transform="rotate(0 48 48)" />
        <line x1="48" y1="5" x2="48" y2="11" transform="rotate(90 48 48)" />
        <line x1="48" y1="5" x2="48" y2="11" transform="rotate(180 48 48)" />
        <line x1="48" y1="5" x2="48" y2="11" transform="rotate(270 48 48)" />
      </g>
      <g className={cn('watch-sweep', alert ? 'text-ember' : 'text-gold')}>
        <path fill="url(#watch-sweep-gradient)" d="M48 48 L48 6 A42 42 0 0 1 74 14 Z" />
      </g>
      <circle className={cn(alert ? 'fill-ember' : 'fill-gold')} cx="48" cy="48" r="3" />
    </svg>
  )
}

// Sparkline draws a session's risk history as a 120x24 line.
function Sparkline({ history, alert }: { history: number[]; alert: boolean }) {
  const values = history.length > 0 ? history : [0]
  const step = values.length > 1 ? 120 / (values.length - 1) : 0
  const d = values
    .map((v, i) => {
      const clamped = Math.min(Math.max(Number.isFinite(v) ? v : 0, 0), 1)
      const y = 22 - clamped * 20
      return `${i === 0 ? 'M' : 'L'}${(i * step).toFixed(2)},${y.toFixed(2)}`
    })
    .join(' ')
  return (
    <svg
      className={cn('inline-block align-middle', alert ? 'text-ember' : 'text-gold')}
      width="120"
      height="24"
      viewBox="0 0 120 24"
      role="img"
      aria-label={`Risk history, ${values.length} points`}
    >
      <path d={d} fill="none" stroke="currentColor" strokeWidth="1.5" />
    </svg>
  )
}

export function Monitor({ onOpenMaze }: { onOpenMaze: () => void }) {
  const [snapshot, setSnapshot] = useState<PerimeterSnapshot | null>(null)
  const [offline, setOffline] = useState(false)
  const [feed, setFeed] = useState<SentinelEvent[]>([])
  const [config, setConfig] = useState<PerimeterConfig | null>(null)
  const [detail, setDetail] = useState<PerimeterSession | null>(null)

  // The event stream drives the feed and triggers a reconcile, so the table is
  // never more than a beat behind without polling it every second.
  useEffect(() => {
    let live = true
    let pending: number | undefined
    const poll = () => {
      getJSON<PerimeterSnapshot>('/api/perimeter/sessions')
        .then((next) => {
          if (!live) return
          setSnapshot(next)
          setOffline(false)
        })
        .catch(() => {
          if (!live) return
          setOffline(true)
        })
    }
    poll()
    const id = window.setInterval(poll, 5000)
    const unsubscribe = subscribeEvents((e) => {
      if (FEED_KINDS[e.kind]) setFeed((prev) => [e, ...prev].slice(0, 20))
      if (pending) return
      pending = window.setTimeout(() => {
        pending = undefined
        if (live) poll()
      }, 250)
    }, '/api/perimeter/events')
    return () => {
      live = false
      window.clearInterval(id)
      if (pending) window.clearTimeout(pending)
      unsubscribe()
    }
  }, [])

  useEffect(() => {
    getJSON<PerimeterConfig>('/api/perimeter/config')
      .then(setConfig)
      .catch(() => setConfig(null))
  }, [])

  async function toggleLadder(key: keyof PerimeterLadder) {
    if (!config) return
    const previous = config
    const ladder = { ...config.ladder, [key]: !config.ladder[key] }
    setConfig({ ...config, ladder })
    try {
      const res = await fetch(`${API}/api/perimeter/config`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ladder }),
      })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
    } catch {
      setConfig(previous)
    }
  }

  const sessions = snapshot?.sessions ?? []
  const absorbed = snapshot?.absorbed ?? 0
  const agents = sessions.filter((s) => s.level >= 2).length
  const fastest = fastestDetection(sessions)

  const stats: { label: string; value: string }[] = [
    { label: 'Sessions', value: String(sessions.length) },
    { label: 'Agents caught', value: String(agents) },
    { label: 'Requests absorbed', value: String(absorbed) },
    { label: 'Fastest detection', value: fastest === null ? '—' : `${(fastest / 1000).toFixed(1)} s` },
  ]

  return (
    <section className="space-y-6" aria-label="Perimeter">
      <div className="flex flex-wrap items-center gap-6">
        <WatchRing alert={agents > 0} />
        <dl className="grid min-w-0 flex-1 grid-cols-2 gap-x-8 gap-y-4 sm:grid-cols-4">
          {stats.map((stat) => (
            <div key={stat.label} className="min-w-0">
              <dt className="text-[11px] uppercase tracking-[0.08em] text-ash-dim">{stat.label}</dt>
              <dd className="mt-1.5 font-mono text-[30px] font-medium leading-none tabular-nums text-ivory">
                {stat.value}
              </dd>
            </div>
          ))}
        </dl>
      </div>

      {config && (
        <p className="text-[11px] text-ash-dim">
          Suspicious ≥ {config.thresholds[0].toFixed(2)} · Agent ≥ {config.thresholds[1].toFixed(2)} ·
          Tarpit ≥ {config.thresholds[2].toFixed(2)}
        </p>
      )}

      {offline && (
        <p
          role="status"
          className="rounded-md bg-basalt px-4 py-2 font-mono text-[12px] text-ash"
        >
          Perimeter offline — start it with make dev
        </p>
      )}

      {config && (
        <section className="rounded-lg bg-panel p-4">
          <div className="flex items-baseline justify-between">
            <h2 className="text-[11px] uppercase tracking-[0.08em] text-ash-dim">Response ladder</h2>
            <span className="text-[11px] text-ash-dim">applies live</span>
          </div>
          <div className="mt-3 grid gap-3 sm:grid-cols-3">
            {(
              [
                ['decoy_links', 'Decoy links', 'Offer fake routes to flagged sessions'],
                ['maze', 'Serve decoys', 'Serve the approved bundle to flagged sessions'],
                ['tarpit', 'Tarpit', 'Slow the session down'],
              ] as [keyof PerimeterLadder, string, string][]
            ).map(([key, label, hint]) => {
              const on = config.ladder[key]
              return (
                <button
                  key={key}
                  type="button"
                  role="switch"
                  aria-checked={on}
                  onClick={() => void toggleLadder(key)}
                  className="flex items-center justify-between gap-3 rounded-md border border-seam/60 px-3 py-2 text-left transition-colors hover:border-seam"
                >
                  <span className="min-w-0">
                    <span className="block text-[13px] text-ivory">{label}</span>
                    <span className="block text-[11px] leading-snug text-ash-dim">{hint}</span>
                  </span>
                  <span
                    aria-hidden
                    className={cn(
                      'relative h-4 w-7 shrink-0 rounded-full transition-colors',
                      on ? 'bg-gold' : 'bg-ash/50 ring-1 ring-ash/40',
                    )}
                  >
                    <span
                      className={cn(
                        'absolute top-0.5 size-3 rounded-full bg-void transition-transform',
                        on ? 'left-3.5' : 'left-0.5',
                      )}
                    />
                  </span>
                </button>
              )
            })}
          </div>
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 pt-3 text-[11px]">
            <span className="text-ash-dim">
              {config.maze_bundle ? (
                <>
                  Serving <span className="text-ivory">{bundleName(config.maze_bundle)}</span> · signed
                </>
              ) : (
                <>Serving the built-in stub bundle — approve one in Maze</>
              )}
            </span>
            <button
              type="button"
              onClick={onOpenMaze}
              className="min-h-6 rounded px-1 text-[11px] font-medium text-gold transition-colors hover:text-gold-bright focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
            >
              Open Maze
            </button>
          </div>
        </section>
      )}

      <div className="overflow-x-auto rounded-lg bg-panel">
        <table className="w-full border-collapse text-[13px]">
          <caption className="sr-only">Active Perimeter sessions</caption>
          <thead>
            <tr className="text-left">
              {['Session', 'Risk', 'Level', 'Requests', 'Detected in', 'Reason'].map((head) => (
                <th
                  key={head}
                  scope="col"
                  className="whitespace-nowrap px-4 py-2 text-[10px] font-medium uppercase tracking-[0.08em] text-ash-dim"
                >
                  {head}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {sessions.map((s) => {
              const level = clampLevel(s.level)
              const alert = s.level >= 2
              return (
                <tr
                  key={s.id}
                  className="transition-colors even:bg-white/[0.015] hover:bg-raised/40"
                >
                  <td className="whitespace-nowrap px-4 py-1.5">
                    <button
                      type="button"
                      onClick={() => setDetail(s)}
                      className="min-h-6 rounded px-1 font-mono text-gold transition-colors hover:text-gold-bright focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
                    >
                      {s.id}
                    </button>
                  </td>
                  <td className="whitespace-nowrap px-4 py-1.5">
                    <span className={cn('mr-2.5 font-mono tabular-nums', alert ? 'text-ember' : s.level === 1 ? 'text-gold' : 'text-ivory')}>
                      {s.risk.toFixed(2)}
                    </span>
                    <Sparkline history={s.history} alert={alert} />
                  </td>
                  <td className="px-4 py-1.5">
                    <Badge className={LEVEL_TONES[level]}>{LEVEL_LABELS[level]}</Badge>
                  </td>
                  <td className="px-4 py-1.5 font-mono tabular-nums text-ivory">{s.requests}</td>
                  <td className="px-4 py-1.5 font-mono tabular-nums text-ivory">
                    {fmtSeconds(s.latency_ms)}
                  </td>
                  <td className="max-w-[42ch] truncate px-4 py-1.5 text-ash" title={s.reason || undefined}>{s.reason || '—'}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
        {sessions.length === 0 && !offline && (
          <p className="px-4 py-6 text-center text-[13px] text-ash-dim">No sessions yet.</p>
        )}
      </div>

      <section aria-labelledby="feed-title" className="rounded-lg bg-panel p-4">
        <h2 id="feed-title" className="text-[11px] uppercase tracking-[0.08em] text-ash-dim">
          Live feed
        </h2>
        <ul className="mt-2">
          {feed.map((e, i) => (
            <li
              key={`${e.ts}-${e.session}-${e.kind}-${i}`}
              className="grid grid-cols-[72px_150px_90px_minmax(0,1fr)] items-baseline gap-3 py-1.5 text-[12px]"
            >
              <time className="font-mono tabular-nums text-ash-dim" dateTime={e.ts}>
                {clock(e.ts)}
              </time>
              <span className="truncate font-mono text-gold">{e.session}</span>
              <span className="text-[10px] uppercase tracking-wide text-ash">{e.kind}</span>
              <span className="truncate text-ash">{e.reason || '—'}</span>
            </li>
          ))}
          {feed.length === 0 && (
            <li className="py-2 text-[13px] text-ash-dim">Waiting for Perimeter events…</li>
          )}
        </ul>
      </section>

      <Dialog open={detail !== null} onOpenChange={(open) => !open && setDetail(null)}>
        <DialogContent>
          <DialogTitle>Session {detail?.id}</DialogTitle>
          <DialogDescription>
            Every number here came from Perimeter; nothing is inferred in the UI.
          </DialogDescription>
          {detail && (
            <div className="mt-4 space-y-3">
              <div className="flex items-center gap-2">
                <Badge className={LEVEL_TONES[clampLevel(detail.level)]}>
                  {LEVEL_LABELS[clampLevel(detail.level)]}
                </Badge>
                <span className="font-mono text-[12px] text-ivory">risk {detail.risk.toFixed(2)}</span>
              </div>
              <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-[12px]">
                {[
                  ['Requests', String(detail.requests)],
                  ['Detected in', fmtSeconds(detail.latency_ms)],
                  ['First seen', clock(detail.first_seen)],
                  ['Last seen', clock(detail.last_seen)],
                ].map(([k, v]) => (
                  <div key={k} className="flex justify-between gap-4 pb-1">
                    <dt className="text-ash">{k}</dt>
                    <dd className="font-mono tabular-nums text-ivory">{v}</dd>
                  </div>
                ))}
              </dl>
              <div>
                <div className="text-[11px] uppercase tracking-[0.08em] text-ash-dim">Risk history</div>
                <div className="mt-1 text-gold">
                  <Sparkline history={detail.history} alert={detail.level >= 2} />
                </div>
              </div>
              <div>
                <div className="text-[11px] uppercase tracking-[0.08em] text-ash-dim">Reason</div>
                <p className="mt-1 text-[13px] leading-snug text-ivory">{detail.reason || '—'}</p>
              </div>
              <div>
                <div className="text-[11px] uppercase tracking-[0.08em] text-ash-dim">User agent</div>
                <p className="mt-1 break-all font-mono text-[11px] leading-snug text-ash">
                  {detail.ua || '—'}
                </p>
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>
    </section>
  )
}
