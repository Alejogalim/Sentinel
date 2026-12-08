import { useEffect, useRef, useState } from 'react'
import { motion } from 'motion/react'
import type { ScanPoint } from '../../lib/api'
import { SEVERITIES, type FindingCounts } from '../../lib/findings'
import { copyabilityBand, copyabilityOf } from '../../lib/score'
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
 * The Dragnet headline: copyability (100 minus the hardening score, high = easy
 * to clone), how it moved since the last scan, its trend, and what to do next.
 * One horizontal card; it stacks under 720 px.
 */
export function ScoreHero(p: {
  hardening: number | null
  history: ScanPoint[]
  counts: FindingCounts
  autofixable: number
  scanning: boolean
  scannedAt?: string
  agentWorking: boolean
}) {
  const { hardening, history, counts, autofixable, scanning, scannedAt, agentWorking } = p

  const current = hardening === null ? null : copyabilityOf(hardening)
  const band = current === null ? null : copyabilityBand(current)
  const animated = useCountUp(current ?? 0, 700)
  const shown = Math.round(animated)

  // The newest history point is normally this scan; compare with the one before it.
  // If history has not caught up yet, the newest point is already the previous scan.
  const newest = history[history.length - 1]
  const includesCurrent = hardening !== null && newest !== undefined && newest.score === hardening
  const previous = history[history.length - (includesCurrent ? 2 : 1)]
  const delta =
    current !== null && previous !== undefined ? Math.round(current - copyabilityOf(previous.score)) : 0

  const trend = history.map((h) => copyabilityOf(h.score))
  const pips = SEVERITIES.filter((s) => counts[s] > 0)
  const things = counts.total
  const scannedLabel =
    scannedAt && !Number.isNaN(new Date(scannedAt).getTime())
      ? new Date(scannedAt).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })
      : null

  let status = 'Nothing left to fix'
  if (scanning) status = 'Scanning…'
  else if (hardening === null) status = 'Not scanned yet'
  else if (things > 0)
    status = `${things} ${things === 1 ? 'thing' : 'things'} to fix${autofixable > 0 ? ` · ${autofixable} fixable automatically` : ''}`

  // Screen readers hear the score when it moves, not on every frame of the count-up.
  const [announcement, setAnnouncement] = useState('')
  const announced = useRef(current)
  useEffect(() => {
    const prev = announced.current
    announced.current = current
    if (current === null || current === prev) return
    setAnnouncement(
      prev === null
        ? `Copyability ${current}`
        : `Copyability ${current}, ${current < prev ? 'down' : 'up'} from ${prev}`,
    )
  }, [current])

  return (
    <Card role="region" aria-label="Copyability" className="p-5 min-[720px]:p-6">
      <div className="flex flex-col gap-6 min-[720px]:flex-row min-[720px]:items-center min-[720px]:gap-8">
        <div className="min-w-0 min-[720px]:w-[280px] min-[720px]:shrink-0">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
            <span className="text-[10px] uppercase tracking-widest text-ash">Copyability</span>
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
                className={cn(
                  'font-display text-6xl leading-none tabular-nums',
                  band?.tone ?? 'text-ash-dim',
                )}
              >
                {current === null ? '—' : shown}
              </span>
            )}
            {band && !scanning && (
              <span className={cn('pb-1 text-[11px] uppercase tracking-widest', band.tone)}>
                {band.label}
              </span>
            )}
          </div>

          <div aria-hidden className="mt-4 h-1.5 w-full overflow-hidden rounded-full bg-raised">
            {scanning ? (
              <Shimmer className="h-full w-full" />
            ) : (
              <div
                className={cn('h-full rounded-full', band?.bar)}
                style={{ width: `${current === null ? 0 : animated}%` }}
              />
            )}
          </div>
          <div className="mt-1.5 flex justify-between font-mono text-[10px] text-ash-dim">
            <span>0</span>
            <span>higher = easier to clone</span>
            <span>100</span>
          </div>
        </div>

        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <p className="text-[15px] text-ivory">{status}</p>
            {agentWorking && (
              <span className="inline-flex items-center gap-2 text-[12px] text-gold">
                <span aria-hidden className="size-1.5 animate-pulse rounded-full bg-gold" />
                Agent working
              </span>
            )}
          </div>

          {pips.length > 0 && (
            <ul aria-label="Open findings by severity" className="mt-3 flex flex-wrap gap-x-4 gap-y-2">
              {pips.map((s) => (
                <li key={s} className="flex items-center gap-2 text-[12px] text-ash">
                  <span aria-hidden className={cn('size-2 rounded-full', pipTone[s])} />
                  <span className="font-mono text-ivory">{counts[s]}</span>
                  {s}
                </li>
              ))}
            </ul>
          )}

          {scannedLabel && (
            <p className="mt-3 text-[11px] text-ash-dim">
              Scanned <time dateTime={scannedAt}>{scannedLabel}</time>
            </p>
          )}
        </div>

        {trend.length >= 2 && (
          <div className="min-[720px]:w-[200px] min-[720px]:shrink-0">
            <Sparkline values={trend} width={200} height={48} className="h-auto w-full text-gold" />
            <p className="mt-2 text-[10px] uppercase tracking-widest text-ash-dim">
              Last {trend.length} scans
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
