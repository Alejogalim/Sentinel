import { useEffect, useMemo, useRef, useState } from 'react'
import {
  CORE,
  api,
  type CoreEvent,
  type PerimeterSession,
  type PerimeterSnapshot,
} from '../lib/api'
import { useCore } from '../lib/useCore'
import { useEvents } from '../lib/useEvents'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '../components/ui/dialog'
import { ChevronDown } from 'lucide-react'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card } from '../components/ui/card'
import { cn } from '../lib/utils'

// PerimeterLadder / PerimeterConfig mirror the gateway's /api/perimeter/config body.
// Only the fields this screen reads and writes are named.
type PerimeterLadder = { decoy_links: boolean; maze: boolean; tarpit: boolean }
type PerimeterConfig = { thresholds: number[]; ladder: PerimeterLadder; maze_bundle: string }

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
  attack: true,
}

/** The app name the gateway's bundle belongs to, from its file name. */
function bundleName(path: string): string {
  const base = path.split('/').pop() ?? path
  return base.replace(/\.bundle\.json$/i, '')
}

/** Level → dot colour, shared by group headers and session rows. */
function levelDot(level: number): string {
  return level >= 3
    ? 'bg-ember'
    : level === 2
      ? 'bg-ember/70'
      : level === 1
        ? 'bg-gold'
        : 'bg-ash/50'
}

/** A 0–1 risk as a thin meter. */
function RiskBar({ value, alert, className }: { value: number; alert: boolean; className?: string }) {
  const pct = Math.min(Math.max(value, 0), 1) * 100
  return (
    <span aria-hidden className={cn('block h-1 shrink-0 overflow-hidden bg-seam/70', className)}>
      <span
        className={cn('block h-full', alert ? 'bg-ember' : 'bg-gold')}
        style={{ width: `${pct}%` }}
      />
    </span>
  )
}

/** Compact "how long ago" for a session row. */
function ago(iso: string): string {
  const ms = Date.now() - new Date(iso).getTime()
  if (!Number.isFinite(ms)) return '—'
  const s = Math.max(0, Math.round(ms / 1000))
  if (s < 60) return `${s}s`
  const m = Math.round(s / 60)
  if (m < 60) return `${m}m`
  const h = Math.round(m / 60)
  return `${h}h`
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

/** Why a session is flagged, as chips. shield:* is an attack the shield refused. */
function SignalList({ signals, limit }: { signals: string[] | null; limit?: number }) {
  // Go marshals an empty string slice as null.
  const list = signals ?? []
  if (list.length === 0) return <span className="text-ash-dim">—</span>
  const shown = limit === undefined ? list : list.slice(0, limit)
  return (
    <span className="flex flex-wrap items-center gap-1">
      {shown.map((sig) => (
        <span
          key={sig}
          className={cn(
            'rounded-sm border px-1.5 py-px font-mono text-[10px]',
            sig.startsWith('shield:') ? 'border-ember/60 text-ember' : 'border-seam text-ash',
          )}
        >
          {sig}
        </span>
      ))}
      {limit !== undefined && list.length > limit && (
        <span className="font-mono text-[10px] text-ash-dim">+{list.length - limit}</span>
      )}
    </span>
  )
}

/** The gold scope. It sweeps slowly, and turns ember with a single pulse when
    agents are present. */
function WatchRing({ alert }: { alert: boolean }) {
  return (
    <svg
      className={cn('size-28 shrink-0', alert && 'watch-ring-alert')}
      width="112"
      height="112"
      viewBox="0 0 96 96"
      role="img"
      aria-label={alert ? 'Agents detected' : 'Watching for agents'}
    >
      <defs>
        <radialGradient id="watch-sweep-gradient" cx="48" cy="48" r="42" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="currentColor" stopOpacity="0.12" />
          <stop offset="100%" stopColor="currentColor" stopOpacity="0.55" />
        </radialGradient>
      </defs>

      {/* Rim, range rings */}
      <circle
        className={cn('fill-none stroke-[1.5]', alert ? 'stroke-ember' : 'stroke-seam')}
        cx="48"
        cy="48"
        r="44"
      />
      {[34, 24, 14].map((r) => (
        <circle
          key={r}
          className={cn('fill-none stroke-1', alert ? 'stroke-ember/35' : 'stroke-seam/70')}
          cx="48"
          cy="48"
          r={r}
        />
      ))}

      {/* Crosshair spokes */}
      <g className={cn(alert ? 'stroke-ember/40' : 'stroke-seam/80')} strokeWidth="0.75">
        {[0, 45, 90, 135].map((deg) => (
          <line
            key={deg}
            x1="4"
            y1="48"
            x2="92"
            y2="48"
            transform={`rotate(${deg} 48 48)`}
          />
        ))}
      </g>

      {/* Rim graduations: 60 minor, every fifth longer */}
      <g className={cn(alert ? 'stroke-ember/70' : 'stroke-gold-deep')} strokeWidth="1">
        {Array.from({ length: 60 }).map((_, i) => (
          <line
            key={i}
            x1="48"
            y1="4"
            x2="48"
            y2={i % 5 === 0 ? '11' : '8'}
            transform={`rotate(${i * 6} 48 48)`}
          />
        ))}
      </g>

      {/* Sweep */}
      <g className={cn('watch-sweep', alert ? 'text-ember' : 'text-gold')}>
        <path fill="url(#watch-sweep-gradient)" d="M48 48 L48 6 A42 42 0 0 1 78 18 Z" />
      </g>

      <circle className={cn(alert ? 'fill-ember' : 'fill-gold')} cx="48" cy="48" r="2.5" />
    </svg>
  )
}

// Sparkline draws a session's risk history as a line. Defaults match the table.
function Sparkline({
  history,
  alert,
  width = 120,
  height = 24,
  className,
}: {
  history: number[]
  alert: boolean
  width?: number
  height?: number
  className?: string
}) {
  const values = history.length > 0 ? history : [0]
  const pad = 2
  const step = values.length > 1 ? (width - pad * 2) / (values.length - 1) : 0
  const d = values
    .map((v, i) => {
      const clamped = Math.min(Math.max(Number.isFinite(v) ? v : 0, 0), 1)
      const y = height - pad - clamped * (height - pad * 2)
      return `${i === 0 ? 'M' : 'L'}${(pad + i * step).toFixed(2)},${y.toFixed(2)}`
    })
    .join(' ')
  return (
    <svg
      className={cn('inline-block align-middle', className, alert ? 'text-ember' : 'text-gold')}
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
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
  const [feed, setFeed] = useState<CoreEvent[]>([])
  const [config, setConfig] = useState<PerimeterConfig | null>(null)
  const [detail, setDetail] = useState<PerimeterSession | null>(null)
  const [openLevels, setOpenLevels] = useState<Set<number>>(new Set([0, 1, 2, 3]))
  const [showAllLevels, setShowAllLevels] = useState<Set<number>>(new Set())
  const [levelFilter, setLevelFilter] = useState<'all' | number>('all')
  const [query, setQuery] = useState('')
  // Sessions whose address is still pinned after a session reset: the row offers a
  // second click that releases the address instead of quietly snapping back to L3.
  const [ipPinned, setIpPinned] = useState<Record<string, boolean>>({})

  // The event stream drives the feed and triggers a reconcile, so the table is
  // never more than a beat behind without polling it every second.
  const core = useCore()
  const reconcile = useRef<() => void>(() => {})
  const pending = useRef<number | undefined>(undefined)
  useEvents(core.status, '/api/perimeter/events', (e) => {
    if (FEED_KINDS[e.kind]) setFeed((prev) => [e, ...prev].slice(0, 20))
    if (pending.current !== undefined) return
    pending.current = window.setTimeout(() => {
      pending.current = undefined
      reconcile.current()
    }, 250)
  })

  useEffect(() => {
    let live = true
    const tick = () => {
      if (!live) return
      api
        .perimeterSessions()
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
    reconcile.current = tick
    tick()
    const id = window.setInterval(tick, 5000)
    return () => {
      live = false
      window.clearInterval(id)
      if (pending.current !== undefined) window.clearTimeout(pending.current)
    }
  }, [])

  useEffect(() => {
    fetch(`${CORE}/api/perimeter/config`)
      .then((res) => (res.ok ? (res.json() as Promise<PerimeterConfig>) : Promise.reject()))
      .then(setConfig)
      .catch(() => setConfig(null))
  }, [])

  // resetSession clears one session's ladder state optimistically; the next poll
  // corrects it if Perimeter answers 404 (the session expired) or fails. When the
  // core answers {ipPinned:true} the address is still pinned, so the row keeps a
  // "Release address" click that repeats the reset with ?scope=ip.
  const resetSession = (id: string, scope?: 'ip') => {
    if (scope !== 'ip') {
      setSnapshot((prev) =>
        prev === null
          ? prev
          : {
              ...prev,
              sessions: prev.sessions.map((s) =>
                s.id === id ? { ...s, level: 0, risk: 0, reason: '', signals: [], history: [] } : s,
              ),
            },
      )
    }
    void api
      .resetSession(id, scope)
      .then((res) => {
        setIpPinned((prev) => {
          const next = { ...prev }
          if (res?.ipPinned) next[id] = true
          else delete next[id]
          return next
        })
      })
      .catch(() => {
        // The session is gone, or the core is unreachable; the poll resyncs.
        setIpPinned((prev) => {
          const next = { ...prev }
          delete next[id]
          return next
        })
      })
  }

  async function toggleLadder(key: keyof PerimeterLadder) {
    if (!config) return
    const previous = config
    const ladder = { ...config.ladder, [key]: !config.ladder[key] }
    setConfig({ ...config, ladder })
    try {
      const res = await fetch(`${CORE}/api/perimeter/config`, {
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
  const blocked = snapshot?.blocked ?? 0
  const agents = sessions.filter((s) => s.level >= 2).length
  const fastest = fastestDetection(sessions)

  const grouped = useMemo(
    () =>
      [3, 2, 1, 0]
        .map((level) => {
          const list = sessions
            .filter((s) => clampLevel(s.level) === level)
            .sort((a, b) => b.risk - a.risk || b.requests - a.requests)
          return {
            level,
            label: LEVEL_LABELS[level],
            sessions: list,
            requests: list.reduce((n, s) => n + s.requests, 0),
          }
        })
        .filter((g) => g.sessions.length > 0),
    [snapshot],
  )
  const levelCounts = [3, 2, 1, 0].map(
    (level) => sessions.filter((s) => clampLevel(s.level) === level).length,
  )
  const filtering = levelFilter !== 'all' || query.trim() !== ''
  const visibleGroups = grouped
    .map((g) => {
      const q = query.trim().toLowerCase()
      return {
        ...g,
        sessions: g.sessions.filter((s) => {
          if (levelFilter !== 'all' && g.level !== levelFilter) return false
          if (!q) return true
          return (
            s.id.toLowerCase().includes(q) ||
            s.reason.toLowerCase().includes(q) ||
            s.ua.toLowerCase().includes(q)
          )
        }),
      }
    })
    .filter((g) => g.sessions.length > 0)
  const matched = visibleGroups.reduce((n, g) => n + g.sessions.length, 0)

  function toggleLevel(level: number) {
    setOpenLevels((prev) => {
      const next = new Set(prev)
      if (next.has(level)) next.delete(level)
      else next.add(level)
      return next
    })
  }

  const stats: { label: string; value: string }[] = [
    { label: 'Sessions', value: String(sessions.length) },
    { label: 'Agents caught', value: String(agents) },
    { label: 'Requests absorbed', value: String(absorbed) },
    { label: 'Attacks blocked', value: String(blocked) },
    { label: 'Fastest detection', value: fastest === null ? '—' : `${(fastest / 1000).toFixed(1)} s` },
  ]

  return (
    <section className="space-y-6" aria-label="Perimeter">
      <div className="flex flex-wrap items-center gap-6">
        <WatchRing alert={agents > 0} />
        <dl className="grid min-w-0 flex-1 grid-cols-2 gap-x-8 gap-y-4 sm:grid-cols-3 lg:grid-cols-5">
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
        <section className="border bg-transparent p-6">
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
              className="btn-fill border border-gold/60 px-3 py-1.5 text-[11px] font-medium text-gold [--btn-fill:var(--color-gold)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
            >
              Open Maze
            </button>
          </div>
        </section>
      )}

      {sessions.length === 0 && !offline ? (
        <Card className="py-12 text-center">
          <p className="text-[13px] text-ash">No sessions yet.</p>
          <p className="mt-1 text-[12px] text-ash-dim">
            Start Perimeter with <code className="font-mono text-ivory">make dev</code> and traffic
            will appear here.
          </p>
        </Card>
      ) : (
        <section className="border bg-transparent" aria-label="Live sessions">
          <div className="flex flex-wrap items-center justify-between gap-3 p-6">
            <div className="flex flex-wrap items-baseline gap-x-5 gap-y-1">
              <h2 className="text-[13px] font-semibold text-ivory">Sessions</h2>
              <p className="text-[12px] text-ash">
                {sessions.length} live · {agents} flagged
              </p>
              <ul className="flex flex-wrap gap-3" aria-label="Sessions by level">
                {[3, 2, 1, 0]
                  .filter((level) => levelCounts[3 - level] > 0)
                  .map((level) => (
                    <li key={level} className="flex items-baseline gap-1">
                      <span
                        className={cn(
                          'font-mono text-[12px]',
                          level >= 2 ? 'text-ember' : level === 1 ? 'text-gold' : 'text-ash',
                        )}
                      >
                        {levelCounts[3 - level]}
                      </span>
                      <span className="text-[11px] text-ash-dim">{LEVEL_LABELS[level]}</span>
                    </li>
                  ))}
              </ul>
            </div>
            <div className="flex items-center gap-3">
              {filtering && (
                <span role="status" className="text-[11px] text-ash-dim">
                  Showing {matched} of {sessions.length}
                </span>
              )}
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter sessions"
                aria-label="Filter sessions"
                className="h-9 w-56 border border-ash/40 bg-void px-3 text-[12px] text-ivory placeholder:text-ash"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-1.5 px-6 pb-4" role="group" aria-label="Filter by level">
            {(['all', 3, 2, 1, 0] as const).map((level) => {
              const count = level === 'all' ? sessions.length : levelCounts[3 - level]
              if (level !== 'all' && count === 0) return null
              const active = levelFilter === level
              return (
                <button
                  key={String(level)}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setLevelFilter(level)}
                  className={cn(
                    'btn-fill border px-3 py-1 text-[10px] uppercase tracking-wide',
                    '[--btn-fill:color-mix(in_oklab,var(--color-gold)_12%,transparent)]',
                    '[--btn-hover-color:var(--color-gold-bright)]',
                    active ? 'border-gold/60 text-ivory' : 'border-seam text-ash',
                  )}
                >
                  {level === 'all' ? 'All' : LEVEL_LABELS[level]}
                  <span className="ml-1.5 font-mono text-[10px] text-ash-dim">{count}</span>
                </button>
              )
            })}
          </div>

          {visibleGroups.length === 0 ? (
            <div className="border-t px-6 py-10 text-center">
              <p className="text-[13px] text-ash">No sessions match this filter.</p>
              <Button
                variant="secondary"
                size="sm"
                className="mt-3"
                onClick={() => {
                  setLevelFilter('all')
                  setQuery('')
                }}
              >
                Clear filters
              </Button>
            </div>
          ) : (
            visibleGroups.map((g) => {
              const open = openLevels.has(g.level) || filtering
              const rows = filtering || showAllLevels.has(g.level) ? g.sessions : g.sessions.slice(0, 10)
              return (
                <div key={g.level} className="border-t">
                  <h3 className="m-0">
                    <button
                      type="button"
                      aria-expanded={open}
                      aria-controls={`lvl-rows-${g.level}`}
                      onClick={() => toggleLevel(g.level)}
                      className="flex w-full items-center gap-3 px-6 py-3 text-left transition-colors hover:bg-raised/40"
                    >
                      <ChevronDown
                        aria-hidden
                        strokeWidth={1.5}
                        className={cn(
                          'size-4 shrink-0 text-ash transition-transform',
                          open && 'rotate-180',
                        )}
                      />
                      <span
                        aria-hidden
                        className={cn('size-2 shrink-0 rounded-full', levelDot(g.level))}
                      />
                      <span className="text-[13px] text-ivory">{g.label}</span>
                      <span className="text-[11px] text-ash-dim">
                        {g.sessions.length} {g.sessions.length === 1 ? 'session' : 'sessions'} ·{' '}
                        {g.requests} requests
                      </span>
                    </button>
                  </h3>

                  <div
                    id={`lvl-rows-${g.level}`}
                    inert={!open}
                    className={cn(
                      'grid overflow-hidden transition-[grid-template-rows] duration-200 ease-[cubic-bezier(0.23,1,0.32,1)]',
                      open ? 'grid-rows-[1fr]' : 'grid-rows-[0fr]',
                    )}
                  >
                    <div className="min-h-0">
                      <ul>
                        {rows.map((s) => (
                          <li key={s.id} className="border-t border-seam/40">
                            <div className="flex items-center">
                              <button
                                type="button"
                                onClick={() => setDetail(s)}
                                className="flex min-w-0 flex-1 items-center gap-3 px-6 py-2 text-left transition-colors hover:bg-raised/40"
                              >
                                <span
                                  aria-hidden
                                  className={cn(
                                    'size-1.5 shrink-0 rounded-full',
                                    levelDot(clampLevel(s.level)),
                                  )}
                                />
                                <span
                                  className="w-20 shrink-0 truncate font-mono text-[12px] text-ash"
                                  title={s.id}
                                >
                                  …{s.id.slice(-6)}
                                </span>
                                <RiskBar value={s.risk} alert={s.level >= 2} className="w-16" />
                                <span
                                  className={cn(
                                    'w-9 shrink-0 text-right font-mono text-[12px] tabular-nums',
                                    s.level >= 2
                                      ? 'text-ember'
                                      : s.level === 1
                                        ? 'text-gold'
                                        : 'text-ivory',
                                  )}
                                >
                                  {s.risk.toFixed(2)}
                                </span>
                                <span className="hidden w-12 shrink-0 text-right font-mono text-[11px] tabular-nums text-ash sm:block">
                                  {s.requests}
                                </span>
                                <span className="w-14 shrink-0 text-right font-mono text-[11px] text-ash-dim">
                                  {ago(s.last_seen)}
                                </span>
                                {(s.signals ?? []).length > 0 && (
                                  <span className="hidden shrink-0 sm:block">
                                    <SignalList signals={s.signals} limit={2} />
                                  </span>
                                )}
                                <span
                                  className="min-w-0 flex-1 truncate text-[12px] text-ash"
                                  title={s.reason || undefined}
                                >
                                  {s.reason || '—'}
                                </span>
                                <span className="sr-only">Open session {s.id}</span>
                              </button>
                              <div className="flex shrink-0 items-center gap-2 pr-6">
                                <button
                                  type="button"
                                  onClick={() => resetSession(s.id)}
                                  className="rounded border border-seam px-2 py-1 text-[10px] uppercase tracking-wide text-ash transition-colors hover:border-gold/60 hover:text-gold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
                                >
                                  Reset<span className="sr-only"> session {s.id}</span>
                                </button>
                                {ipPinned[s.id] && (
                                  <button
                                    type="button"
                                    onClick={() => resetSession(s.id, 'ip')}
                                    title="Also clear this address's record budget and cookie-less counters"
                                    className="rounded border border-gold/60 px-2 py-1 text-[10px] uppercase tracking-wide text-gold transition-colors hover:border-gold hover:text-gold-bright focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
                                  >
                                    Release address
                                    <span className="sr-only"> for session {s.id}, still pinned</span>
                                  </button>
                                )}
                              </div>
                            </div>
                          </li>
                        ))}
                      </ul>
                      {!filtering && g.sessions.length > 10 && (
                        <div className="border-t border-seam/40 px-6 py-2">
                          <button
                            type="button"
                            onClick={() =>
                              setShowAllLevels((prev) => {
                                const next = new Set(prev)
                                if (next.has(g.level)) next.delete(g.level)
                                else next.add(g.level)
                                return next
                              })
                            }
                            className="rounded text-[11px] text-gold transition-colors hover:text-gold-bright focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
                          >
                            {showAllLevels.has(g.level)
                              ? 'Show fewer'
                              : `Show all ${g.sessions.length}`}
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )
            })
          )}
        </section>
      )}

      <section aria-labelledby="feed-title" className="border bg-transparent p-6">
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
              <span
                className={cn(
                  'text-[10px] uppercase tracking-wide',
                  e.kind === 'attack' ? 'text-ember' : 'text-ash',
                )}
              >
                {e.kind}
              </span>
              <span className="truncate text-ash">
                {e.reason || '—'}
                {e.kind === 'attack' && e.path && (
                  <span className="ml-1 font-mono text-ash-dim">{e.path}</span>
                )}
              </span>
            </li>
          ))}
          {feed.length === 0 && (
            <li className="py-2 text-[13px] text-ash-dim">Waiting for Perimeter events…</li>
          )}
        </ul>
      </section>

      <Dialog open={detail !== null} onOpenChange={(open) => !open && setDetail(null)}>
        <DialogContent>
          <div className="pr-8">
            <div className="text-[10px] uppercase tracking-[0.08em] text-ash-dim">Session</div>
            <DialogTitle className="mt-1 break-all font-mono text-[14px]">
              {detail?.id ?? '—'}
            </DialogTitle>
            <DialogDescription>
              A live Perimeter session. Every number comes from the gateway; nothing is inferred
              here.
            </DialogDescription>
          </div>

          {detail && (
            <div className="mt-6 space-y-6">
              <div>
                <div className="flex items-end justify-between gap-4">
                  <div>
                    <div className="text-[10px] uppercase tracking-[0.08em] text-ash-dim">Risk</div>
                    <div
                      className={cn(
                        'mt-1 font-mono text-[40px] leading-none tabular-nums',
                        detail.level >= 2
                          ? 'text-ember'
                          : detail.level === 1
                            ? 'text-gold'
                            : 'text-ivory',
                      )}
                    >
                      {detail.risk.toFixed(2)}
                    </div>
                  </div>
                  <Badge className={LEVEL_TONES[clampLevel(detail.level)]}>
                    {LEVEL_LABELS[clampLevel(detail.level)]}
                  </Badge>
                </div>
                <RiskBar value={detail.risk} alert={detail.level >= 2} className="mt-3 w-full" />
              </div>

              <dl className="grid grid-cols-2 gap-4 sm:grid-cols-4">
                {[
                  ['Requests', String(detail.requests)],
                  ['Detected in', fmtSeconds(detail.latency_ms)],
                  ['First seen', clock(detail.first_seen)],
                  ['Last seen', clock(detail.last_seen)],
                ].map(([label, value]) => (
                  <div key={label} className="min-w-0">
                    <dt className="text-[10px] uppercase tracking-[0.08em] text-ash-dim">
                      {label}
                    </dt>
                    <dd className="mt-1 font-mono text-[13px] tabular-nums text-ivory">{value}</dd>
                  </div>
                ))}
              </dl>

              <div>
                <div className="text-[10px] uppercase tracking-[0.08em] text-ash-dim">
                  Risk history
                </div>
                {detail.history.length > 1 ? (
                  <div className="mt-2">
                    <Sparkline
                      history={detail.history}
                      alert={detail.level >= 2}
                      width={440}
                      height={44}
                      className="w-full"
                    />
                  </div>
                ) : (
                  <p className="mt-2 text-[12px] text-ash-dim">
                    Not enough requests yet for a history.
                  </p>
                )}
              </div>

              <div>
                <div className="text-[10px] uppercase tracking-[0.08em] text-ash-dim">Signals</div>
                <div className="mt-1.5">
                  <SignalList signals={detail.signals} />
                </div>
              </div>

              <div className="border-l-2 border-amber pl-4">
                <div className="text-[10px] uppercase tracking-[0.08em] text-amber">
                  Why it was flagged
                </div>
                <p className="mt-1 text-[13px] leading-[1.55] text-ivory">
                  {detail.reason || '—'}
                </p>
              </div>

              <div>
                <div className="text-[10px] uppercase tracking-[0.08em] text-ash-dim">
                  User agent
                </div>
                <p className="mt-1 break-all font-mono text-[12px] leading-relaxed text-ash">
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
