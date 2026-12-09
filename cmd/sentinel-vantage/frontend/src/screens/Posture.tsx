import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  api,
  type PerimeterOverview,
  type PostureSnapshot,
  type PostureTimelineEntry,
} from '../lib/api'
import type { AppView } from '../lib/useApps'
import type { CoreStatus } from '../lib/useCore'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '../components/ui/card'
import { cn } from '../lib/utils'

/**
 * Posture is the one screen that answers the one question.
 *
 * Eight features each prove something true about an app, and eight reports is
 * not a product. This reads what they already recorded and puts it in one place:
 * what the app gives away, what defended it, and what to do next. It never
 * probes — every number here was measured by something that already ran, and
 * the screen says which.
 */
export function Posture({
  apps,
  status,
  onGoTo,
}: {
  apps: AppView[]
  status: CoreStatus
  onGoTo: (id: string) => void
}) {
  const [selected, setSelected] = useState<number | null>(apps[0]?.id ?? null)
  const [snap, setSnap] = useState<PostureSnapshot | null>(null)
  const [timeline, setTimeline] = useState<PostureTimelineEntry[]>([])
  const [perimeter, setPerimeter] = useState<PerimeterOverview | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (selected === null && apps.length > 0) setSelected(apps[0].id)
  }, [apps, selected])

  const load = useCallback(async () => {
    if (selected === null || status !== 'online') return
    setLoading(true)
    try {
      const [s, t, p] = await Promise.all([
        api.posture(selected),
        api.postureTimeline(selected, 12),
        // A core without the Perimeter routes leaves the Defense card at "not measured".
        api.perimeterOverview(selected).catch(() => null),
      ])
      setSnap(s)
      setTimeline(t)
      setPerimeter(p)
      setError(null)
    } catch (e) {
      setSnap(null)
      setTimeline([])
      setError(e instanceof Error ? e.message : 'The core did not answer.')
    } finally {
      setLoading(false)
    }
  }, [selected, status])

  useEffect(() => {
    void load()
  }, [load])

  const defenseLive =
    perimeter?.connected && perimeter.status
      ? `Last 15 min: ${perimeter.status.last15m.requests} requests · ${perimeter.status.last15m.records} records · ${perimeter.status.last15m.stopped} stopped · ${perimeter.status.last15m.marks} marks`
      : perimeter
        ? 'Perimeter is not connected for this app, so nothing is being measured live.'
        : null

  if (apps.length === 0) {
    return (
      <Card className="py-10 text-center">
        <CardTitle className="text-base">No app to grade yet</CardTitle>
        <CardBody className="mx-auto mt-2 max-w-md">
          Add an app first. Posture reads what the other features measured, so it needs one of them
          to have run.
        </CardBody>
      </Card>
    )
  }

  return (
    <>
      <div className="mb-4 flex flex-wrap gap-2" role="group" aria-label="App to grade">
        {apps.map((a) => (
          <button
            key={a.id}
            type="button"
            aria-pressed={a.id === selected}
            onClick={() => setSelected(a.id)}
            className={cn(
              'rounded-md border px-3 py-1.5 text-xs',
              a.id === selected
                ? 'border-gold/50 bg-raised font-medium text-ivory'
                : 'border-seam text-ash hover:text-ivory',
            )}
          >
            {a.name}
          </button>
        ))}
        <Button variant="ghost" size="sm" onClick={() => void load()} disabled={loading}>
          {loading ? 'Reading…' : 'Refresh'}
        </Button>
      </div>

      {error && <p className="mb-4 text-sm text-ember">{error}</p>}

      {snap && (
        <>
          <div className="mb-4 grid gap-4 sm:grid-cols-2">
            <ScoreCard
              label="Resilience"
              value={snap.exposure ?? null}
              what="Higher is better. Starts from the inverse of the last Red Team run's score, less the leaks a source scan found. Not the same number as Dragnet's Exposure (lower is better)."
              missing="No attack and no source scan yet. Nothing has measured what this app gives away."
              action={snap.exposure === null ? { label: 'Run the Red Team', go: 'vantage' } : null}
              onGoTo={onGoTo}
            />
            <ScoreCard
              label="Defense"
              value={snap.defense ?? null}
              what="What the app did about it: whether the gateway pushed back on traffic it judged."
              missing="Not measured: no gateway traffic, no canary found in a copy, no clone named."
              live={defenseLive}
              action={snap.defense === null ? { label: 'See Perimeter', go: 'perimeter' } : null}
              onGoTo={onGoTo}
            />
          </div>

          <Card className="mb-4">
            <CardHeader>
              <CardTitle>What to do next</CardTitle>
            </CardHeader>
            <p className="mt-1 text-sm leading-relaxed text-ivory/90">{snap.pressure}</p>
          </Card>

          <Card className="mb-4">
            <CardHeader>
              <CardTitle>What the numbers are made of</CardTitle>
            </CardHeader>
            <div className="mt-2 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-ash">
                  <tr>
                    <th className="py-1 pr-4 font-normal uppercase tracking-widest">Input</th>
                    <th className="py-1 pr-4 font-normal uppercase tracking-widest">Value</th>
                    <th className="py-1 font-normal uppercase tracking-widest">Where it came from</th>
                  </tr>
                </thead>
                <tbody className="text-ivory/85">
                  <Row
                    label="Last attack"
                    value={
                      snap.inputs.attack
                        ? `${snap.inputs.attack.score}/100 · ${snap.inputs.attack.mode} · ${snap.inputs.attack.findings} finding(s)`
                        : 'never'
                    }
                    from="Red Team"
                  />
                  <Row
                    label="Open findings"
                    value={`${snap.inputs.openFindings.total} (${snap.inputs.openFindings.critical} critical, ${snap.inputs.openFindings.high} high)`}
                    from="Red Team, lifetime list"
                  />
                  <Row
                    label="Source leaks"
                    value={
                      snap.inputs.leaks.total > 0
                        ? `${snap.inputs.leaks.total} (${snap.inputs.leaks.critical} critical, ${snap.inputs.leaks.high} high)`
                        : 'none recorded'
                    }
                    from="Dragnet"
                  />
                  <Row label="Canaries planted" value={String(snap.inputs.canaries)} from="Tripwire" />
                  <Row
                    label="Canaries found in a copy"
                    value={String(snap.inputs.canariesSeen)}
                    from="Nightscope"
                  />
                  <Row label="Lookalikes named" value={String(snap.inputs.clones)} from="Nightscope" />
                  <Row
                    label="Gateway requests judged"
                    value={String(snap.inputs.gatewayEvents)}
                    from="Perimeter, live window"
                  />
                  <Row
                    label="Gateway refused or trapped"
                    value={String(snap.inputs.gatewayBlocked)}
                    from="Perimeter, live window"
                  />
                </tbody>
              </table>
            </div>
            <p className="mt-3 text-xs text-ash">
              Every number above was measured by the feature named beside it. This screen starts no
              probe of its own: a posture you cannot trace is a posture you cannot act on.
            </p>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>The app's story</CardTitle>
              <Badge tone="ash">{timeline.length} event(s)</Badge>
            </CardHeader>
            {timeline.length === 0 ? (
              <p className="mt-2 text-xs text-ash">
                Nothing has happened yet. Run the Red Team to start the record.
              </p>
            ) : (
              <ol className="mt-3 space-y-2">
                {timeline.map((e, i) => (
                  <li key={`${e.at}-${i}`} className="flex gap-3 text-sm">
                    <span
                      className={cn(
                        'mt-1.5 size-1.5 shrink-0 rounded-full',
                        e.bad ? 'bg-ember' : e.good ? 'bg-verdigris' : 'bg-gold/60',
                      )}
                      aria-hidden
                    />
                    <div className="min-w-0">
                      <p className="text-ivory">{e.detail}</p>
                      <p className="mt-0.5 text-[11px] text-ash">
                        {kindLabel(e.kind)} · {when(e.at)}
                      </p>
                    </div>
                  </li>
                ))}
              </ol>
            )}
          </Card>
        </>
      )}
    </>
  )
}

function ScoreCard({
  label,
  value,
  what,
  missing,
  live,
  action,
  onGoTo,
}: {
  label: string
  value: number | null
  what: string
  missing: string
  /** A present-tense line from the live gateway, when there is one. */
  live?: string | null
  action: { label: string; go: string } | null
  onGoTo: (id: string) => void
}) {
  return (
    <Card>
      <p className="text-xs uppercase tracking-widest text-ash">{label}</p>
      {value === null ? (
        <>
          <p className="mt-1 font-display text-3xl text-ash">—</p>
          <p className="mt-2 text-xs leading-snug text-ash">{missing}</p>
          {action && (
            <Button variant="ghost" size="sm" className="mt-2" onClick={() => onGoTo(action.go)}>
              {action.label}
            </Button>
          )}
        </>
      ) : (
        <>
          <p
            className={cn(
              'mt-1 font-display text-4xl',
              value >= 80 ? 'text-verdigris' : value >= 50 ? 'text-gold' : 'text-ember',
            )}
          >
            {value}
            <span className="ml-1 text-base text-ash">/100</span>
          </p>
          <p className="mt-2 text-xs leading-snug text-ash">{what}</p>
        </>
      )}
      {live && <p className="mt-2 text-[11px] leading-snug text-ash-dim">{live}</p>}
    </Card>
  )
}

function Row({ label, value, from }: { label: string; value: string; from: string }) {
  return (
    <tr className="border-t border-seam">
      <td className="py-1.5 pr-4 text-ash">{label}</td>
      <td className="py-1.5 pr-4 font-mono">{value}</td>
      <td className="py-1.5 text-ash">{from}</td>
    </tr>
  )
}

function kindLabel(kind: string) {
  switch (kind) {
    case 'attack':
      return 'Red Team'
    case 'leak':
      return 'Dragnet'
    case 'clone':
      return 'Nightscope'
    case 'canary':
      return 'Tripwire'
    case 'gateway':
      return 'Perimeter'
    case 'witness':
      return 'Witness'
    default:
      return kind
  }
}

function when(iso: string) {
  if (!iso) return 'unknown time'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return 'unknown time'
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  })
}
