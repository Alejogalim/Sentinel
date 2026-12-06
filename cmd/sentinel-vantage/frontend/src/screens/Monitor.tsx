import {useEffect, useState} from 'react'
import {api, type CoreEvent, type PerimeterSession, type PerimeterSnapshot} from '../lib/api'
import type {CoreStatus} from '../lib/useCore'
import {useEvents} from '../lib/useEvents'
import './monitor.css'

// LEVEL_LABELS names the ladder levels, index = level.
const LEVEL_LABELS = ['Watching', 'Suspicious', 'Agent', 'Tarpit'] as const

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
    return d.toLocaleTimeString([], {hour12: false})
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

// WatchRing is the gold scope: it sweeps slowly and turns ember, pulsing once, when agents are present.
function WatchRing({alert}: { alert: boolean }) {
    return (
        <svg
            className={alert ? 'watch-ring is-alert' : 'watch-ring'}
            width="96"
            height="96"
            viewBox="0 0 96 96"
            role="img"
            aria-label={alert ? 'Agents detected' : 'Watching for agents'}
        >
            <circle className="ring-rim" cx="48" cy="48" r="44"/>
            <circle className="ring-inner" cx="48" cy="48" r="34"/>
            <g className="ring-ticks">
                <line x1="48" y1="5" x2="48" y2="11" transform="rotate(0 48 48)"/>
                <line x1="48" y1="5" x2="48" y2="11" transform="rotate(90 48 48)"/>
                <line x1="48" y1="5" x2="48" y2="11" transform="rotate(180 48 48)"/>
                <line x1="48" y1="5" x2="48" y2="11" transform="rotate(270 48 48)"/>
            </g>
            <g className="watch-sweep">
                <path className="sweep-fill" d="M48 48 L48 6 A42 42 0 0 1 68 8 Z"/>
                <line className="sweep-edge" x1="48" y1="48" x2="48" y2="6"/>
            </g>
            <circle className="ring-hub" cx="48" cy="48" r="3"/>
        </svg>
    )
}

// Sparkline draws a session's risk history as a 120x24 line.
function Sparkline({history, alert}: { history: number[], alert: boolean }) {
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
            className={alert ? 'spark is-alert' : 'spark'}
            width="120"
            height="24"
            viewBox="0 0 120 24"
            role="img"
            aria-label={`Risk history, ${values.length} points`}
        >
            <path className="spark-line" d={d} fill="none" strokeWidth="1.5"/>
        </svg>
    )
}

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

            {offline && (
                <p className="monitor-offline" role="status">
                    Perimeter offline — start it with make dev
                </p>
            )}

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
                </ul>
            </section>
        </section>
    )
}
