import type { WitnessView } from '../../lib/api'
import type { Version } from './model'
import { authorityName, plural, rekorLabel, stampDateUTC, stampTimeUTC } from './model'

/**
 * The first proof, as four facts rather than a hero number:
 * when it was stamped, by whom, where the log entry lives, and how much
 * history that version has. Presence only; the proof dialog does the checks.
 */
export function RecordSummary({
  versions,
  bundles,
  firstSigned,
  earliest,
  latest,
  ready,
  cannotRead,
}: {
  versions: Version[]
  bundles: WitnessView[]
  firstSigned?: WitnessView
  earliest?: WitnessView
  latest?: WitnessView
  ready: boolean
  cannotRead: boolean
}) {
  const first = firstSigned ?? earliest
  const stamped = first?.tsaGenTime ?? first?.created
  const stampedCaption = first?.tsaGenTime
    ? 'Signed time'
    : first?.tsa
      ? 'Recorded time'
      : 'Recorded (claimed)'
  const authority = first?.tsa ? authorityName(first.tsaUrl) : 'No timestamp'
  const log = first?.rekor ? rekorLabel(first) : 'No log entry'
  const latestLabel = latest ? stampDateUTC(latest.created) : 'not yet'
  const unavailable = cannotRead

  const value = (text: string) => (unavailable ? 'Not available' : ready ? text : 'Reading…')

  return (
    <section
      aria-labelledby="witness-first-proof"
      className="border border-seam bg-transparent p-6 shadow-[inset_0_1px_0_rgba(239,232,216,0.05)]"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="witness-first-proof" className="text-[13px] font-medium text-ivory">
          First proof
        </h2>
        <span className="text-[11px] text-ash-dim">
          {firstSigned
            ? 'The earliest signed record'
            : earliest
              ? 'The earliest record'
              : 'No proof yet'}
        </span>
      </div>

      <dl className="mt-4 grid gap-5 sm:grid-cols-2 xl:grid-cols-4">
        <div className="min-w-0">
          <dt className="text-[11px] text-ash">Stamped</dt>
          <dd className="mt-1 text-[15px] font-medium text-ivory">
            {value(first ? stampDateUTC(stamped) : 'No proof yet')}
          </dd>
          <dd className="min-h-[16px] font-mono text-[11px] text-ash">
            {first && ready && !unavailable ? stampTimeUTC(stamped) : ''}
          </dd>
          <dd className="mt-1 text-[11px] text-ash-dim">{stampedCaption}</dd>
        </div>

        <div className="min-w-0">
          <dt className="text-[11px] text-ash">Authority</dt>
          <dd className="mt-1 text-[15px] font-medium text-ivory">
            {value(first ? authority : 'No timestamp')}
          </dd>
          <dd className="mt-1 text-[11px] text-ash-dim">Timestamp authority</dd>
        </div>

        <div className="min-w-0">
          <dt className="text-[11px] text-ash">Public log</dt>
          <dd className="mt-1 text-[15px] font-medium text-ivory">
            {value(first ? log : 'No log entry')}
          </dd>
          <dd className="mt-1 text-[11px] text-ash-dim">Transparency log</dd>
        </div>

        <div className="min-w-0">
          <dt className="text-[11px] text-ash">History</dt>
          <dd className="mt-1 text-[15px] font-medium text-ivory">
            {value(ready ? plural(versions.length, 'version') : 'Reading…')}
          </dd>
          <dd className="mt-1 text-[11px] text-ash-dim">
            {ready ? `${plural(bundles.length, 'recording')} · latest ${latestLabel}` : 'Reading records…'}
          </dd>
        </div>
      </dl>
    </section>
  )
}
