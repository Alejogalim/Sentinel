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
        className="mt-2 h-1 w-full overflow-hidden bg-ivory/10"
      >
        <div
          className="h-full bg-gold/80 transition-[width] duration-700 ease-out"
          style={{ width: `${width}%` }}
        />
      </div>
      <p className="mt-1.5 text-[11px] leading-relaxed text-ash">{row.n}</p>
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
    <div className="flex flex-col gap-6">
      {!measured ? (
        <div>
          <p className="text-[13px] text-ash">Exposure</p>
          <p className="mt-2 text-[20px] font-medium text-ivory">Sentinel could not measure this build.</p>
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
          <div className="grid grid-cols-1 gap-7 md:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)] md:gap-10">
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
              <p className="mt-4 max-w-[34ch] text-[15px] leading-relaxed text-ivory">
                of your sensitive code, straight from what {appName} ships.
              </p>
              <p className="mt-2 text-[11px] leading-relaxed text-ash">
                {measurement.dirty
                  ? 'Measured from your working tree, including uncommitted changes.'
                  : measurement.commit
                    ? `Measured at commit ${measurement.commit.slice(0, 8)}.`
                    : 'Measured from the folder as it is now.'}
              </p>
            </div>

            <div className="space-y-5">
              <div role="group" aria-label="What a copier can read" className="space-y-5">
                {rows.map((row) => (
                  <Meter key={row.key} row={row} />
                ))}
              </div>
              {leaks.length > 0 && (
                <ul aria-label="Blueprints that ship" className="flex flex-wrap gap-2">
                  {leaks.map((leak, i) => (
                    <li key={`${leak.kind}-${leak.file}-${i}`}>
                      <span
                        title={`${leak.file}${leak.detail ? ` — ${leak.detail}` : ''}`}
                        className="inline-flex min-h-8 items-center gap-1.5 border border-amber/40 px-2 py-1 text-[11px] text-amber"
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

      {summary && <p className="max-w-[78ch] text-[13px] leading-relaxed text-ivory">{summary}</p>}
    </div>
  )
}
