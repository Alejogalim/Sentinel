import type { CoreEvent, PerimeterActivity, PerimeterClient } from '../../lib/api'
import { cn } from '../../lib/utils'
import { clock, num, shortId } from './format'

const OUTCOME_LABEL: Record<string, string> = {
  stopped: 'Client stopped',
  canary_served: 'Mark served',
  attack: 'Attack refused',
  allowed: 'Client allowed',
  forgotten: 'Client forgotten',
  upstream_down: 'Upstream down',
  upstream_up: 'Upstream up',
  tarpit: 'Tarpitted',
  decoy_hit: 'Decoy served',
}

/** The kinds that are an outcome for the person, not a per-request trace. */
export const OUTCOME_KINDS: Record<string, true> = {
  stopped: true,
  canary_served: true,
  attack: true,
  allowed: true,
  forgotten: true,
  upstream_down: true,
  upstream_up: true,
  tarpit: true,
  decoy_hit: true,
}

export type ActivityWindow = '1h' | '24h' | '7d'
export const ACTIVITY_WINDOWS: ActivityWindow[] = ['1h', '24h', '7d']

/** A small two-line chart: requests in gold, records in verdigris, stopped buckets in ember. */
function Sparkline({ activity }: { activity: PerimeterActivity }) {
  const buckets = activity.buckets ?? []
  const width = 640
  const height = 96
  const pad = 6
  const n = buckets.length
  if (n === 0) return null

  const max = Math.max(
    1,
    ...buckets.map((b) => Math.max(b.requests ?? 0, b.records ?? 0)),
  )
  const x = (i: number) => pad + (n > 1 ? (i / (n - 1)) * (width - pad * 2) : (width - pad * 2) / 2)
  const y = (v: number) => height - pad - (Math.max(0, v) / max) * (height - pad * 2)
  const line = (pick: (b: PerimeterActivity['buckets'][number]) => number) =>
    buckets.map((b, i) => `${i === 0 ? 'M' : 'L'}${x(i).toFixed(1)},${y(pick(b)).toFixed(1)}`).join(' ')

  const requests = buckets.reduce((s, b) => s + (b.requests ?? 0), 0)
  const records = buckets.reduce((s, b) => s + (b.records ?? 0), 0)
  const stopped = buckets.reduce((s, b) => s + (b.stopped ?? 0), 0)
  const marks = buckets.reduce((s, b) => s + (b.marks ?? 0), 0)
  const bucketMinutes = Math.round((activity.bucketSeconds ?? 0) / 60)

  return (
    <div>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label={`Requests and records over the last ${activity.window}: ${num(requests)} requests, ${num(records)} records, ${num(stopped)} stopped, ${num(marks)} marks`}
        className="h-24 w-full"
        preserveAspectRatio="none"
      >
        <line x1={pad} y1={height - pad} x2={width - pad} y2={height - pad} className="stroke-seam" strokeWidth="1" />
        {buckets.map((b, i) =>
          (b.stopped ?? 0) > 0 ? (
            <circle
              key={`stop-${i}`}
              cx={x(i)}
              cy={y(max)}
              r="2"
              className="fill-ember"
            />
          ) : null,
        )}
        <path d={line((b) => b.requests ?? 0)} fill="none" className="stroke-gold" strokeWidth="1.5" />
        <path d={line((b) => b.records ?? 0)} fill="none" className="stroke-verdigris" strokeWidth="1.5" strokeDasharray="3 3" />
      </svg>
      <div className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-ash">
        <span className="flex items-center gap-1.5">
          <span aria-hidden className="h-px w-4 bg-gold" /> requests
        </span>
        <span className="flex items-center gap-1.5">
          <span aria-hidden className="h-px w-4 border-t border-dashed border-verdigris" /> records
        </span>
        <span className="flex items-center gap-1.5">
          <span aria-hidden className="size-1.5 rounded-full bg-ember" /> stopped
        </span>
        <span className="ml-auto text-ash-dim">
          {bucketMinutes > 0 ? `${bucketMinutes} min buckets` : 'live buckets'}
        </span>
      </div>
    </div>
  )
}

/**
 * What actually happened, as outcomes rather than a request trace: the buckets
 * from /activity and the events the gateway publishes. Quiet is said in words,
 * because an empty list is not the same as nothing having been checked.
 */
export function Outcomes({
  activity,
  window,
  onWindowChange,
  loading,
  error,
  onRetry,
  events,
  clients,
  quiet24,
  onOpenClient,
}: {
  activity: PerimeterActivity | null
  window: ActivityWindow
  onWindowChange: (w: ActivityWindow) => void
  loading: boolean
  error: string | null
  onRetry: () => void
  events: CoreEvent[]
  clients: PerimeterClient[]
  /** Totals for the last 24 h when the chart is on another window; null while unknown. */
  quiet24: { stopped: number; marks: number; attacks: number } | null
  onOpenClient: (id: string) => void
}) {
  const quiet =
    events.length === 0 &&
    quiet24 !== null &&
    quiet24.stopped + quiet24.marks + quiet24.attacks === 0

  return (
    <section aria-labelledby="outcomes-title" className="border border-seam/60">
      <div className="flex flex-wrap items-center gap-3 px-4 py-3">
        <h2 id="outcomes-title" className="text-[13px] font-semibold text-ivory">
          What happened
        </h2>
        <span className="text-[11px] text-ash-dim">outcomes only</span>
        <div role="group" aria-label="Chart window" className="ml-auto flex flex-wrap gap-1">
          {ACTIVITY_WINDOWS.map((w) => {
            const active = window === w
            return (
              <button
                key={w}
                type="button"
                aria-pressed={active}
                onClick={() => onWindowChange(w)}
                className={cn(
                  'rounded border px-2.5 py-1 text-[11px] transition-colors',
                  active
                    ? 'border-gold/60 bg-raised text-ivory'
                    : 'border-seam text-ash hover:border-gold/40 hover:text-ivory',
                )}
              >
                {w}
              </button>
            )
          })}
        </div>
      </div>

      <div className="px-4 pb-3">
        {loading && !activity && (
          <p role="status" className="text-[12px] text-ash">
            Reading activity…
          </p>
        )}
        {error && (
          <p role="alert" className="text-[12px] text-ember">
            {error}{' '}
            <button
              type="button"
              onClick={onRetry}
              className="min-h-6 text-gold underline decoration-gold/50 underline-offset-2 hover:decoration-gold"
            >
              Try again
            </button>
          </p>
        )}
        {activity && <Sparkline activity={activity} />}
        {activity && (activity.buckets ?? []).length === 0 && (
          <p className="text-[12px] text-ash">
            No requests reached the gateway in the last {activity.window || window}.
          </p>
        )}
      </div>

      <div className="border-t border-seam/60 px-4 py-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h3 className="text-[11px] uppercase tracking-[0.08em] text-ash-dim">Live outcomes</h3>
          <span className="text-[10px] text-ash-dim">since this screen opened</span>
        </div>

        {events.length === 0 ? (
          quiet ? (
            <p className="mt-2 text-[13px] leading-[1.55] text-ash">
              Watching. No client crossed a budget or received a mark in the last 24 h.
            </p>
          ) : (
            <p className="mt-2 text-[12px] text-ash">
              Nothing since this screen opened. The chart above holds the last {window}.
            </p>
          )
        ) : (
          <ul aria-label="Outcome events" className="mt-1 divide-y divide-seam/40">
            {events.map((e, i) => {
              const clickable = Boolean(e.client)
              const content = (
                <>
                  <time className="font-mono tabular-nums text-ash-dim" dateTime={e.ts}>
                    {clock(e.ts)}
                  </time>
                  <span
                    className={
                      e.kind === 'stopped' || e.kind === 'attack' || e.kind === 'upstream_down'
                        ? 'text-ember'
                        : e.kind === 'allowed' || e.kind === 'forgotten' || e.kind === 'upstream_up'
                          ? 'text-verdigris'
                          : 'text-amber'
                    }
                  >
                    {OUTCOME_LABEL[e.kind] ?? e.kind}
                  </span>
                  {e.client && (
                    <span className="truncate text-ivory">
                      {clients.find((c) => c.id === e.client)?.uaLabel || shortId(e.client)}
                    </span>
                  )}
                  <span className="min-w-0 truncate text-ash">
                    {e.path && <span className="mr-1 font-mono">{e.path}</span>}
                    {e.reason || ''}
                  </span>
                </>
              )
              return (
                <li key={`${e.ts}-${e.kind}-${i}`}>
                  {clickable ? (
                    <button
                      type="button"
                      onClick={() => onOpenClient(e.client!)}
                      aria-haspopup="dialog"
                      className="grid w-full grid-cols-[64px_118px_minmax(0,140px)_minmax(0,1fr)] items-baseline gap-2 py-1.5 text-left text-[11px] transition-colors hover:bg-raised/40"
                    >
                      {content}
                      <span className="sr-only">Open this client</span>
                    </button>
                  ) : (
                    <div className="grid grid-cols-[64px_118px_minmax(0,140px)_minmax(0,1fr)] items-baseline gap-2 py-1.5 text-[11px]">
                      {content}
                    </div>
                  )}
                </li>
              )
            })}
          </ul>
        )}
      </div>
    </section>
  )
}
