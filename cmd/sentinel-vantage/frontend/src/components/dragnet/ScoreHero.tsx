import { useEffect, useRef, useState } from 'react'
import { motion } from 'motion/react'
import type { Finding, ScanPoint, ScanReport } from '../../lib/api'
import { SEVERITIES, plainTitle } from '../../lib/findings'
import { exposureBand, exposureOf } from '../../lib/score'
import { useCountUp } from '../../lib/useCountUp'
import { cn } from '../../lib/utils'
import { Card } from '../ui/card'
import { Sparkline } from './Sparkline'

const pipTone: Record<(typeof SEVERITIES)[number], string> = {
  critical: 'bg-ember',
  high: 'bg-ember/70',
  medium: 'bg-ash',
  low: 'bg-ash-dim',
}

/** A quiet sweep of light across a placeholder; the static block is the reduced-motion result. */
function Shimmer({ className }: { className?: string }) {
  return (
    <span aria-hidden className={cn('relative block overflow-hidden rounded-sm bg-raised', className)}>
      <motion.span
        className="absolute inset-y-0 left-0 w-1/2 bg-[linear-gradient(90deg,transparent,rgba(239,232,216,0.10),transparent)]"
        initial={{ x: '-100%' }}
        animate={{ x: '200%' }}
        transition={{ duration: 1.4, ease: 'linear', repeat: Infinity }}
      />
    </span>
  )
}

/**
 * Structural findings are shown in their own line and never scored. Everything
 * else is closable: accepted ones still count toward the band, but are not
 * things left to fix.
 */
function splitFindings(findings: Finding[]) {
  const open: Finding[] = []
  let accepted = 0
  for (const f of findings) {
    if (f.class === 'structural') continue
    if (f.accepted) accepted++
    else open.push(f)
  }
  return { open, accepted, closable: open.length + accepted }
}

/**
 * The Dragnet headline: exposure (0-100, lower is better), how it moved since
 * the last scan, its trend across scans, and what to do next. One horizontal
 * card; it stacks under 720 px.
 */
export function ScoreHero(p: {
  report: ScanReport | null
  history: ScanPoint[]
  scanning: boolean
  agentWorking: boolean
}) {
  const { report, history, scanning, agentWorking } = p

  const exposure = report ? exposureOf(report) : null
  const band = report && !scanning && exposure !== null ? exposureBand(report) : null
  const animated = useCountUp(exposure ?? 0, 700)
  const shown = Math.round(animated)

  const { open, accepted, closable } = splitFindings(report?.findings ?? [])
  const autofixable = open.filter((f) => f.autofix).length
  const coverage = report?.coverage
  const structural = report?.structural ?? 0
  const skipped = (coverage?.skipped ?? []).filter((s) => s.count > 0)
  const notRead = skipped.reduce((n, s) => n + s.count, 0)
  const worst = [...open].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity))[0]
  const pips = SEVERITIES.map((s) => ({ s, n: open.filter((f) => f.severity === s).length })).filter(
    (x) => x.n > 0,
  )

  // The delta compares exposure with the scan before this one, and only when both
  // were scored by the same model. The current report is normally already in
  // history; if it is not yet, the newest point is the previous scan.
  const scannedAt = report?.scannedAt
  const idx = scannedAt === undefined ? -1 : history.findIndex((h) => h.scannedAt === scannedAt)
  const previous = idx >= 0 ? history[idx - 1] : scannedAt !== undefined ? history[history.length - 1] : undefined
  const previousExposure =
    previous && previous.model === 2 && typeof previous.exposure === 'number' ? previous.exposure : null
  const delta =
    report?.model === 2 && exposure !== null && previousExposure !== null
      ? Math.round(exposure - previousExposure)
      : 0

  // Points from the previous scoring model are drawn muted. Their value is the
  // old copyability (100 minus the old score), so the trend keeps its history.
  const series: { value: number; model: number }[] = []
  for (const h of history) {
    if (h.model === 2) {
      if (typeof h.exposure === 'number') series.push({ value: h.exposure, model: 2 })
    } else {
      series.push({ value: 100 - h.score, model: 1 })
    }
  }
  const firstNew = series.findIndex((x) => x.model === 2)
  const modern = series.filter((x) => x.model === 2).length

  const scannedLabel =
    scannedAt && !Number.isNaN(new Date(scannedAt).getTime())
      ? new Date(scannedAt).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })
      : null

  let status: string
  if (scanning) status = 'Scanning…'
  else if (!report) status = 'Not scanned yet'
  else if (exposure === null) status = 'Not measured: nothing readable'
  else if (closable === 0)
    status = coverage
      ? `Nothing found by ${coverage.rules} rules across ${coverage.files} files.`
      : 'Nothing found.'
  else if (open.length > 0)
    status = `${open.length} ${open.length === 1 ? 'thing' : 'things'} to fix${
      autofixable > 0 ? ` · ${autofixable} fixable automatically` : ''
    }`
  else status = 'Nothing left to fix'

  // Screen readers hear exposure when it moves, not on every frame of the count-up.
  const [announcement, setAnnouncement] = useState('')
  const announced = useRef(exposure)
  useEffect(() => {
    const prev = announced.current
    announced.current = exposure
    if (exposure === null || exposure === prev) return
    setAnnouncement(
      prev === null ? `Exposure ${exposure}` : `Exposure ${exposure}, ${exposure < prev ? 'down' : 'up'} from ${prev}`,
    )
  }, [exposure])

  return (
    <Card role="region" aria-label="Exposure" className="p-5 min-[720px]:p-6">
      <div className="flex flex-col gap-6 min-[720px]:flex-row min-[720px]:items-center min-[720px]:gap-8">
        <div className="min-w-0 min-[720px]:w-[280px] min-[720px]:shrink-0">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
            <span className="text-[10px] uppercase tracking-widest text-ash">Exposure</span>
            {delta !== 0 && (
              <span
                className={cn(
                  'rounded-full border px-2 py-0.5 font-mono text-[11px] [animation:fade-in_200ms_ease-out]',
                  delta < 0 ? 'border-verdigris/40 text-verdigris' : 'border-ember/50 text-ember',
                )}
              >
                {delta < 0 ? '↓' : '↑'} {Math.abs(delta)} since last scan
              </span>
            )}
          </div>

          <div className="mt-3 flex items-end gap-3">
            {scanning ? (
              <Shimmer className="h-[60px] w-[88px]" />
            ) : (
              <span
                className={cn('font-display text-6xl leading-none tabular-nums', band?.tone ?? 'text-ash-dim')}
              >
                {exposure === null ? '—' : shown}
              </span>
            )}
            {band && (
              <span className={cn('pb-1 text-[11px] uppercase tracking-widest', band.tone)}>{band.label}</span>
            )}
            {report && !scanning && exposure === null && (
              <span className="pb-1 text-[11px] uppercase tracking-widest text-ash">Not measured</span>
            )}
          </div>

          <div aria-hidden className="mt-4 h-1.5 w-full overflow-hidden rounded-full bg-raised">
            {scanning ? (
              <Shimmer className="h-full w-full" />
            ) : (
              <div
                className={cn('h-full rounded-full', band?.bar)}
                style={{ width: `${exposure === null ? 0 : animated}%` }}
              />
            )}
          </div>
          <div className="mt-1.5 flex justify-between font-mono text-[10px] text-ash-dim">
            <span>0</span>
            <span>lower is better</span>
            <span>100</span>
          </div>
        </div>

        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <p className="text-[15px] text-ivory">{status}</p>
            {accepted > 0 && report && exposure !== null && (
              <span className="text-[12px] text-ash">
                accepted: {accepted}
                {report.exposureOpen !== null && report.exposureOpen !== exposure
                  ? ` (open exposure ${report.exposureOpen})`
                  : ''}
              </span>
            )}
            {agentWorking && (
              <span className="inline-flex items-center gap-2 text-[12px] text-gold">
                <span aria-hidden className="size-1.5 animate-pulse rounded-full bg-gold" />
                Agent working
              </span>
            )}
          </div>

          {pips.length > 0 && (
            <ul aria-label="Open findings by severity" className="mt-3 flex flex-wrap gap-x-4 gap-y-2">
              {pips.map(({ s, n }) => (
                <li key={s} className="flex items-center gap-2 text-[12px] text-ash">
                  <span aria-hidden className={cn('size-2 rounded-full', pipTone[s])} />
                  <span className="font-mono text-ivory">{n}</span>
                  {s}
                </li>
              ))}
            </ul>
          )}

          {worst && exposure !== null && (
            <p className="mt-3 text-[13px] text-ivory">
              Fix {open.length} closable {open.length === 1 ? 'item' : 'items'}: {plainTitle[worst.category]}.
            </p>
          )}

          {report && notRead > 0 && (
            <p className="mt-3 text-[11px] text-ash-dim">
              Not read: {notRead} {notRead === 1 ? 'file' : 'files'} ({skipped.map((s) => s.what).join(', ')})
            </p>
          )}

          {structural > 0 && (
            <p className="mt-3 text-[11px] text-ash-dim">
              Structural, not scored: {structural}{' '}
              {structural === 1 ? 'route or surface' : 'routes and surfaces'} anyone who loads the app gets.
              Sentinel can make them less useful, not invisible.
            </p>
          )}

          {scannedLabel && (
            <p className="mt-3 text-[11px] text-ash-dim">
              Scanned <time dateTime={scannedAt}>{scannedLabel}</time>
            </p>
          )}
        </div>

        {series.length >= 2 && modern >= 2 && (
          <div className="min-[720px]:w-[200px] min-[720px]:shrink-0">
            <Sparkline
              values={series.map((x) => x.value)}
              modelBreak={firstNew > 0 ? firstNew : undefined}
              width={200}
              height={48}
              className="h-auto w-full text-gold"
            />
            <p className="mt-2 text-[10px] uppercase tracking-widest text-ash-dim">
              Last {series.length} scans
              {firstNew > 0 && (
                <span title="Muted points were scored by the earlier, count-based model.">
                  {' '}
                  · scoring changed
                </span>
              )}
            </p>
          </div>
        )}
      </div>

      <p aria-live="polite" className="sr-only">
        {announcement}
      </p>
    </Card>
  )
}
