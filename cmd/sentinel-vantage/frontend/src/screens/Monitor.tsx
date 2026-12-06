import {useEffect, useState} from 'react'
import {api, type CoreEvent, type PerimeterSession, type PerimeterSnapshot} from '../lib/api'
import type {CoreStatus} from '../lib/useCore'
import {useEvents} from '../lib/useEvents'
import './monitor.css'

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
  const [feed, setFeed] = useState<SentinelEvent[]>([])
  const [config, setConfig] = useState<PerimeterConfig | null>(null)
  const [detail, setDetail] = useState<PerimeterSession | null>(null)
  const [openLevels, setOpenLevels] = useState<Set<number>>(new Set([0, 1, 2, 3]))
  const [showAllLevels, setShowAllLevels] = useState<Set<number>>(new Set())
  const [levelFilter, setLevelFilter] = useState<'all' | number>('all')
  const [query, setQuery] = useState('')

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

// Monitor is the Perimeter screen: live sessions, detection stats and event feed.
export default function Monitor({status}: {status: CoreStatus}) {
    const [snapshot, setSnapshot] = useState<PerimeterSnapshot | null>(null)
    const [offline, setOffline] = useState(false)
    const [feed, setFeed] = useState<CoreEvent[]>([])
    // Sessions whose address is still pinned after a session reset: the row offers a
    // second click that releases the address instead of quietly snapping back to L3.
    const [ipPinned, setIpPinned] = useState<Record<string, boolean>>({})
    // Every frame, not the newest render state: a burst within one render tick
    // would otherwise collapse into a single feed entry.
    useEvents(status, '/api/perimeter/events', (e) => {
        if (!FEED_KINDS[e.kind]) return
        setFeed((prev) => [e, ...prev].slice(0, 20))
    })

    useEffect(() => {
        let live = true
        const poll = () => {
            api.perimeterSessions()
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
        const id = window.setInterval(poll, 1000)
        return () => {
            live = false
            window.clearInterval(id)
        }
    }, [])

    const sessions = snapshot?.sessions ?? []
    const absorbed = snapshot?.absorbed ?? 0
    const blocked = snapshot?.blocked ?? 0
    const agents = sessions.filter((s) => s.level >= 2).length
    const fastest = fastestDetection(sessions)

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
                            s.id === id ? {...s, level: 0, risk: 0, reason: '', signals: [], history: []} : s,
                        ),
                    },
            )
        }
        void api
            .resetSession(id, scope)
            .then((res) => {
                setIpPinned((prev) => {
                    const next = {...prev}
                    if (res?.ipPinned) next[id] = true
                    else delete next[id]
                    return next
                })
            })
            .catch(() => {
                // The session is gone, or the core is unreachable; the poll resyncs.
                setIpPinned((prev) => {
                    const next = {...prev}
                    delete next[id]
                    return next
                })
            })
    }

    return (
        <section className="monitor" aria-labelledby="monitor-title">
            <header className="monitor-head">
                <WatchRing alert={agents > 0}/>
                <div className="monitor-heading">
                    <h2 id="monitor-title">Perimeter</h2>
                    <dl className="monitor-stats">
                        <div>
                            <dt>Sessions</dt>
                            <dd>{sessions.length}</dd>
                        </div>
                        <div>
                            <dt>Agents caught</dt>
                            <dd>{agents}</dd>
                        </div>
                        <div>
                            <dt>Requests absorbed by Maze</dt>
                            <dd>{absorbed}</dd>
                        </div>
                        <div>
                            <dt>Attacks blocked</dt>
                            <dd>{blocked}</dd>
                        </div>
                        <div>
                            <dt>Fastest detection</dt>
                            <dd>{fastest === null ? '—' : `${(fastest / 1000).toFixed(1)} s`}</dd>
                        </div>
                    </dl>
                </div>
            </header>

  const stats: { label: string; value: string }[] = [
    { label: 'Sessions', value: String(sessions.length) },
    { label: 'Agents caught', value: String(agents) },
    { label: 'Requests absorbed', value: String(absorbed) },
    { label: 'Fastest detection', value: fastest === null ? '—' : `${(fastest / 1000).toFixed(1)} s` },
  ]

            <div className="sessions-wrap">
                <table className="sessions">
                    <caption>Active Perimeter sessions</caption>
                    <thead>
                    <tr>
                        <th scope="col">Session</th>
                        <th scope="col">Risk</th>
                        <th scope="col">Level</th>
                        <th scope="col">Requests</th>
                        <th scope="col">Detected in</th>
                        <th scope="col">Signals</th>
                        <th scope="col">Reason</th>
                        <th scope="col"><span className="sr-only">Actions</span></th>
                    </tr>
                    </thead>
                    <tbody>
                    {sessions.map((s) => (
                        <tr key={s.id}>
                            <td className="mono session-id">{s.id}</td>
                            <td className="risk-cell">
                                <span className="mono num risk-value">{s.risk.toFixed(2)}</span>
                                <Sparkline history={s.history} alert={s.level >= 2}/>
                            </td>
                            <td>
                                    <span className={`badge lvl-${clampLevel(s.level)}`}>
                                        {LEVEL_LABELS[clampLevel(s.level)]}
                                    </span>
                            </td>
                            <td className="mono num">{s.requests}</td>
                            <td className="mono num">{fmtSeconds(s.latency_ms)}</td>
                            <td className="signals">
                                {/* Go marshals an empty string slice as null. */}
                                {(s.signals ?? []).length === 0 && <span className="signal-none">—</span>}
                                {(s.signals ?? []).map((sig) => (
                                    <span
                                        key={sig}
                                        className={sig.startsWith('shield:') ? 'signal is-attack' : 'signal'}
                                    >
                                        {sig}
                                    </span>
                                ))}
                            </td>
                            <td className="reason">{s.reason || '—'}</td>
                            <td className="row-actions">
                                <button
                                    type="button"
                                    className="reset-btn"
                                    onClick={() => resetSession(s.id)}
                                >
                                    Reset<span className="sr-only"> session {s.id}</span>
                                </button>
                                {ipPinned[s.id] && (
                                    <button
                                        type="button"
                                        className="reset-btn release-btn"
                                        onClick={() => resetSession(s.id, 'ip')}
                                        title="Also clear this address's record budget and cookie-less counters"
                                    >
                                        Release address<span className="sr-only"> for session {s.id}</span>
                                    </button>
                                )}
                            </td>
                        </tr>
                    ))}
                    </tbody>
                </table>
                {sessions.length === 0 && !offline && (
                    <p className="sessions-empty">No sessions yet.</p>
                )}
            </div>
          ))}
        </dl>
      </div>

            <section className="feed" aria-labelledby="feed-title">
                <h3 id="feed-title">Live feed</h3>
                <ul className="feed-list">
                    {feed.map((e, i) => (
                        <li
                            className={e.kind === 'attack' ? 'feed-item is-attack' : 'feed-item'}
                            key={`${e.ts}-${e.session}-${e.kind}-${i}`}
                        >
                            <time className="mono feed-time" dateTime={e.ts}>{clock(e.ts)}</time>
                            <span className="mono feed-session">{e.session}</span>
                            <span className="feed-kind">{e.kind}</span>
                            <span className="feed-reason">
                                {e.reason || '—'}
                                {e.kind === 'attack' && e.path && (
                                    <span className="feed-path mono"> {e.path}</span>
                                )}
                            </span>
                        </li>
                    ))}
                    {feed.length === 0 && (
                        <li className="feed-empty">Waiting for Perimeter events…</li>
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
                            <button
                              type="button"
                              onClick={() => setDetail(s)}
                              className="flex w-full items-center gap-3 px-6 py-2 text-left transition-colors hover:bg-raised/40"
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
                              <span
                                className="min-w-0 flex-1 truncate text-[12px] text-ash"
                                title={s.reason || undefined}
                              >
                                {s.reason || '—'}
                              </span>
                              <span className="sr-only">Open session {s.id}</span>
                            </button>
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
