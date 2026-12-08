import { Check, CircleCheck, X } from 'lucide-react'
import type { CarbonGate, CarbonMeasurement, CarbonVerifyResult } from '../../lib/api'
import { cn } from '../../lib/utils'
import { Sparkline } from '../dragnet/Sparkline'
import {
  bandLabel,
  bandTone,
  deltaMB,
  deltaSeconds,
  gateCount,
  gateNote,
  gateLabel,
  gateWord,
  percent,
} from './format'

function ShortDate({ iso }: { iso: string }) {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return null
  return <>{d.toLocaleDateString([], { month: 'short', day: 'numeric' })}</>
}

function DeltaMeter({
  label,
  before,
  after,
  n,
}: {
  label: string
  before: number | null
  after: number
  n: string
}) {
  const now = Math.max(0, Math.min(100, after))
  const was = before === null ? null : Math.max(0, Math.min(100, before))
  return (
    <div>
      <div className="flex items-baseline justify-between gap-3">
        <span className="text-[13px] text-ivory">{label}</span>
        <span className="font-mono text-[12px] tabular-nums text-ash">
          {was === null ? '—' : percent(was)} <span aria-hidden>→</span>{' '}
          <span className="text-gold">{percent(after)}</span>
        </span>
      </div>
      <div
        role="meter"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(now)}
        aria-valuetext={`${was === null ? 'not measured before' : `${was}% before`}, ${now}% after. ${n}`}
        className="relative mt-2.5 h-1 w-full bg-raised"
      >
        <div className="h-full bg-gold/80" style={{ width: `${now}%` }} />
        {was !== null && (
          <span
            aria-hidden
            title={`Before: ${was}%`}
            className="absolute -top-1 h-3 w-px bg-ivory/60"
            style={{ left: `${was}%` }}
          />
        )}
      </div>
      <p className="mt-2 text-[11px] leading-relaxed text-ash">{n}</p>
    </div>
  )
}

function GateIcon({ icon }: { icon: 'pass' | 'fail' | 'none' }) {
  if (icon === 'pass')
    return <CircleCheck className="mt-0.5 size-4 shrink-0 text-verdigris" strokeWidth={1.5} aria-hidden />
  if (icon === 'fail') return <X className="mt-0.5 size-4 shrink-0 text-ember" strokeWidth={2} aria-hidden />
  return (
    <span
      aria-hidden
      className="mt-1 size-2.5 shrink-0 rounded-full border border-ash/50"
    />
  )
}

function Gates({ gates }: { gates: CarbonGate[] }) {
  return (
    <ul className="mt-3 divide-y divide-seam/60">
      {gates.map((gate) => {
        const word = gateWord(gate)
        const count = gateCount(gate)
        return (
          <li key={gate.name} className="flex gap-3 py-3.5">
            <GateIcon icon={word.icon} />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                <p className="text-[13px] text-ivory">{gateLabel(gate.name)}</p>
                <span className={cn('text-[12px]', word.className)}>{word.label}</span>
                {count && <span className="font-mono text-[11px] tabular-nums text-ash">{count}</span>}
              </div>
              {gateNote(gate) && (
                <p className="mt-0.5 text-[12px] leading-relaxed text-ash">{gateNote(gate)}</p>
              )}
              {gate.errors && gate.errors.length > 0 && (
                <ul className="mt-1 space-y-0.5">
                  {gate.errors.slice(0, 10).map((error, i) => (
                    <li key={i} className="break-words font-mono text-[11px] leading-relaxed text-ember/90">
                      {error}
                    </li>
                  ))}
                </ul>
              )}
            </div>
            {gate.seconds > 0 && (
              <span className="font-mono text-[10px] tabular-nums text-ash-dim">
                {gate.seconds.toFixed(1)}s
              </span>
            )}
          </li>
        )
      })}
    </ul>
  )
}

/**
 * The proof: exposure before and after, what the change cost, the checks that
 * ran, and what they do not cover. A missing gate is shown as not checked; a
 * skipped test is never counted as a pass.
 */
export function ResultsPanel({
  before,
  verify,
  history,
}: {
  before: CarbonMeasurement | null
  verify: CarbonVerifyResult
  history: CarbonMeasurement[]
}) {
  const after = verify.measurement && verify.measurement.exposure >= 0 ? verify.measurement : null
  const measuredBefore = before && before.exposure >= 0 ? before : null
  const failed = verify.gates.some((g) => g.status === 'fail')
  const anyRan = verify.gates.some((g) => g.status === 'pass')
  const notRun = verify.gates.some((g) => g.status === 'skipped' || g.status === 'not_checked')
  const checkWord = failed
    ? 'A check failed'
    : notRun
      ? 'Nothing failed'
      : anyRan
        ? 'All checks passed'
        : 'No check could run'

  const gates: CarbonGate[] = [...verify.gates]
  if (!gates.some((g) => g.name === 'package')) {
    gates.push({
      name: 'package',
      status: 'not_checked',
      detail: 'Packaged desktop apps are not checked in this version',
      seconds: 0,
    })
  }

  const rows: { label: string; before: number | null; after: number; n: string }[] = after
    ? [
        {
          label: 'Your logic',
          before: measuredBefore?.components.logic ?? null,
          after: after.components.logic,
          n:
            after.counts.logicTotal > 0
              ? `${after.counts.logicShipped} of ${after.counts.logicTotal} functions still ship to the browser`
              : 'No crown-jewel functions found',
        },
        {
          label: 'Names',
          before: measuredBefore?.components.names ?? null,
          after: after.components.names,
          n: `${after.counts.namesFound} of ${after.counts.namesTotal} names readable`,
        },
        {
          label: 'Text',
          before: measuredBefore?.components.text ?? null,
          after: after.components.text,
          n: `${after.counts.textFound} of ${after.counts.textTotal} business strings readable`,
        },
      ]
    : []

  const bothBuilt = Boolean(measuredBefore?.built.ran && after?.built.ran)
  const series = history.filter((m) => m.exposure >= 0)
  const values = series.map((m) => m.exposure)
  const first = series[0]
  const last = series[series.length - 1]

  return (
    <section aria-labelledby="carbon-results-title" className="border border-seam bg-basalt">
      <h2 id="carbon-results-title" className="sr-only">
        Result
      </h2>

      <div className="p-6 min-[720px]:p-8">
        <div className="grid grid-cols-1 gap-7 [@media(min-width:1280px)_and_(min-height:800px)]:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)] [@media(min-width:1280px)_and_(min-height:800px)]:gap-10">
          <div>
            <p className="text-[13px] text-ash">Exposure, before and after</p>
            <p className="sr-only">
              Exposure moved from {measuredBefore ? `${measuredBefore.exposure} percent` : 'not measured'} to{' '}
              {after ? `${after.exposure} percent` : 'not measured'}.
            </p>
            <div aria-hidden className="mt-1 flex items-end gap-3">
              <span className="font-display text-[48px] leading-[0.95] tracking-[-0.02em] tabular-nums text-ash">
                {measuredBefore ? percent(measuredBefore.exposure) : '—'}
              </span>
              <span className="pb-2 text-[22px] leading-none text-ash/70">→</span>
              <span className="font-display text-[48px] leading-[0.95] tracking-[-0.02em] tabular-nums text-gold">
                {after ? percent(after.exposure) : '—'}
              </span>
            </div>

            <p className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px]">
              {after ? (
                <span className={cn('inline-flex items-center gap-2', bandTone(after.band))}>
                  <span aria-hidden className="size-1.5 rounded-full bg-current" />
                  {bandLabel(after.band)} exposure
                </span>
              ) : (
                <span className="text-ash">The hardened build was not measured.</span>
              )}
              <span
                className={cn(
                  'inline-flex items-center gap-1.5',
                  failed ? 'text-ember' : anyRan ? 'text-verdigris' : 'text-ash',
                )}
              >
                {failed ? (
                  <X className="size-3.5" strokeWidth={2} aria-hidden />
                ) : anyRan ? (
                  <Check className="size-3.5" strokeWidth={2} aria-hidden />
                ) : null}
                {checkWord}
              </span>
            </p>

            {!after && (
              <p className="mt-3 max-w-[44ch] text-[12px] leading-relaxed text-ash">
                {verify.measurement?.built.reason ||
                  'The hardened copy did not build, so there is no after number. The checks below say where it stopped.'}
              </p>
            )}

            {bothBuilt && measuredBefore && after && (
              <div className="mt-5 flex flex-wrap gap-2" aria-label="What the change costs">
                <span className="inline-flex items-baseline gap-1.5 border border-seam px-2.5 py-1 text-[11px] text-ash">
                  Size
                  <span className="font-mono text-[12px] tabular-nums text-ivory">
                    {deltaMB(measuredBefore.built.bytes, after.built.bytes)}
                  </span>
                </span>
                <span className="inline-flex items-baseline gap-1.5 border border-seam px-2.5 py-1 text-[11px] text-ash">
                  Build
                  <span className="font-mono text-[12px] tabular-nums text-ivory">
                    {deltaSeconds(measuredBefore.built.seconds, after.built.seconds)}
                  </span>
                </span>
              </div>
            )}
            {!bothBuilt && (
              <p className="mt-4 text-[11px] leading-relaxed text-ash">
                Size and build-time cost need both builds. One of them did not run.
              </p>
            )}
          </div>

          <div className="border-t border-seam pt-6 [@media(min-width:1280px)_and_(min-height:800px)]:border-l [@media(min-width:1280px)_and_(min-height:800px)]:border-t-0 [@media(min-width:1280px)_and_(min-height:800px)]:pl-10 [@media(min-width:1280px)_and_(min-height:800px)]:pt-0">
            {rows.length > 0 ? (
              <div className="space-y-5">
                {rows.map((row) => (
                  <DeltaMeter key={row.label} label={row.label} before={row.before} after={row.after} n={row.n} />
                ))}
              </div>
            ) : (
              <p className="text-[12px] leading-relaxed text-ash">
                Per-component numbers need a build on both sides.
              </p>
            )}
          </div>
        </div>
      </div>

      <div className="border-t border-seam px-6 py-6 min-[720px]:px-8">
        <h3 className="text-[12px] text-ash">Checks on the hardened copy</h3>
        <Gates gates={gates} />
      </div>

      <div className="border-t border-seam px-6 py-6 min-[720px]:px-8">
        <h3 className="text-[12px] text-ash">What this doesn’t cover</h3>
        <p className="mt-1 max-w-[76ch] text-[12px] leading-relaxed text-ash">
          Code that runs on your server, a determined person with enough time, and a leak of your
          own source. Carbon measures what ships and proves the app still works; it never claims
          the code is unreadable.
        </p>
      </div>

      {values.length > 1 && (
        <div className="flex flex-wrap items-center justify-between gap-4 border-t border-seam px-6 py-4 min-[720px]:px-8">
          <div>
            <p className="text-[12px] text-ash">Exposure over {values.length} measurements</p>
            <p className="mt-0.5 text-[11px] text-ash">
              {first && (
                <>
                  <ShortDate iso={first.created} />: {percent(first.exposure)}
                  {' · '}
                </>
              )}
              {last && (
                <>
                  <ShortDate iso={last.created} />: {percent(last.exposure)}
                </>
              )}
            </p>
            <p className="sr-only">
              Exposure went from {values[0]} percent to {values[values.length - 1]} percent over{' '}
              {values.length} measurements.
            </p>
          </div>
          <Sparkline values={values} width={200} height={40} className="text-gold" />
        </div>
      )}
    </section>
  )
}
