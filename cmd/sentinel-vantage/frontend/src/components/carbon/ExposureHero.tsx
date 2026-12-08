import type { CarbonMeasurement } from '../../lib/api'
import { cn } from '../../lib/utils'
import {
  bandLabel,
  bandTone,
  componentRows,
  leakSentence,
  percent,
  type ComponentRow,
} from './format'

function Meter({ row }: { row: ComponentRow }) {
  const width = Math.max(0, Math.min(100, row.value))
  return (
    <div>
      <div className="flex items-baseline justify-between gap-3">
        <span className="text-[13px] text-ivory">{row.label}</span>
        <span className="font-mono text-[12px] tabular-nums text-gold">{percent(row.value)}</span>
      </div>
      <div
        role="meter"
        aria-label={row.label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(width)}
        aria-valuetext={row.n}
        className="mt-2.5 h-1 w-full overflow-hidden bg-raised"
      >
        <div
          className="h-full bg-gold/80 transition-[width] duration-700 ease-out"
          style={{ width: `${width}%` }}
        />
      </div>
      <p className="mt-2 text-[11px] leading-relaxed text-ash">{row.n}</p>
    </div>
  )
}

/**
 * The exposure before a change: one number, three meters with their raw n, and
 * the blueprints that ship. Gold intensity carries the band; ember is never used
 * here, because a copier reading your code is a cost, not an attack.
 */
export function ExposureHero({
  measurement,
  summary,
  appName,
}: {
  measurement: CarbonMeasurement | null
  summary: string
  appName: string
}) {
  const measured = measurement !== null && measurement.exposure >= 0
  const rows = measurement ? componentRows(measurement.counts, measurement.components) : []
  const leaks = measurement?.leaks ?? []

  return (
    <section aria-labelledby="carbon-exposure-title" className="border border-seam bg-basalt">
      <h2 id="carbon-exposure-title" className="sr-only">
        Exposure
      </h2>

      {!measured ? (
        <div className="p-6 min-[720px]:p-8">
          <p className="text-[13px] text-ash">Exposure</p>
          <p className="mt-2 text-[20px] font-medium text-ivory">
            Sentinel could not measure this build.
          </p>
          <p className="mt-2 max-w-[60ch] text-[13px] leading-relaxed text-ash">
            {measurement
              ? measurement.built.reason ||
                'The app did not build, so there is no number for what ships. The plan below is still safe to apply.'
              : 'The scan wrote the plan but no measurement. Scan again to get the before and after numbers; the plan below is still usable.'}
          </p>
          {measurement?.built.command && (
            <p className="mt-2 font-mono text-[11px] text-ash/80">{measurement.built.command}</p>
          )}
        </div>
      ) : (
        <>
          <p className="sr-only">
            A copier can read {measurement.exposure} percent of the sensitive code in {appName}.{' '}
            {bandLabel(measurement.band)} exposure.{' '}
            {measurement.dirty
              ? 'Measured from the working tree, including uncommitted changes.'
              : measurement.commit
                ? `Measured at commit ${measurement.commit}.`
                : 'Measured from the folder as it is now.'}
          </p>
          <div className="grid grid-cols-1 gap-7 p-6 min-[720px]:p-8 [@media(min-width:1280px)_and_(min-height:800px)]:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)] [@media(min-width:1280px)_and_(min-height:800px)]:gap-10">
            <div aria-hidden>
              <p className="text-[13px] text-ash">A copier can read</p>
              <div className="mt-2 flex flex-wrap items-end gap-x-4 gap-y-2">
                <span
                  className={cn(
                    'font-display text-[64px] leading-[0.9] tracking-[-0.02em] tabular-nums',
                    bandTone(measurement.band),
                  )}
                >
                  {measurement.exposure}
                  <span className="text-[0.42em] tracking-normal opacity-70">%</span>
                </span>
                <span className="inline-flex items-center gap-2 pb-1.5 text-[13px] text-gold">
                  <span className={cn('size-1.5 rounded-full bg-current', bandTone(measurement.band))} />
                  {bandLabel(measurement.band)} exposure
                </span>
              </div>
              <p className="mt-5 max-w-[34ch] text-[15px] leading-relaxed text-ivory">
                of your sensitive code, straight from what {appName} ships.
              </p>
              <p className="mt-3 text-[11px] leading-relaxed text-ash">
                {measurement.dirty
                  ? 'Measured from your working tree, including uncommitted changes.'
                  : measurement.commit
                    ? `Measured at commit ${measurement.commit.slice(0, 8)}.`
                    : 'Measured from the folder as it is now.'}
              </p>
            </div>

            <div className="space-y-5 border-t border-seam pt-6 min-[720px]:pt-7 [@media(min-width:1280px)_and_(min-height:800px)]:border-l [@media(min-width:1280px)_and_(min-height:800px)]:border-t-0 [@media(min-width:1280px)_and_(min-height:800px)]:pl-10 [@media(min-width:1280px)_and_(min-height:800px)]:pt-0">
              <div role="group" aria-label="What a copier can read" className="space-y-5">
                {rows.map((row) => (
                  <Meter key={row.key} row={row} />
                ))}
              </div>
              {leaks.length > 0 && (
                <ul aria-label="Blueprints that ship" className="flex flex-wrap gap-2 pt-1">
                  {leaks.map((leak, i) => (
                    <li key={`${leak.kind}-${leak.file}-${i}`}>
                      <span
                        title={`${leak.file}${leak.detail ? ` — ${leak.detail}` : ''}`}
                        className="inline-flex items-center gap-1.5 border border-amber/40 px-2 py-1 text-[11px] text-amber"
                      >
                        <span aria-hidden className="size-1 rounded-full bg-amber" />
                        {leakSentence(leak)}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </>
      )}

      {summary && (
        <p className="border-t border-seam px-6 py-5 text-[13px] leading-relaxed text-ivory min-[720px]:px-8">
          <span className="block max-w-[78ch]">{summary}</span>
        </p>
      )}
    </section>
  )
}
