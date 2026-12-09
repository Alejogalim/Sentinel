import type { MazeStatus } from '../../lib/api'
import { Button } from '../ui/button'
import { navigateTo } from '../perimeter/nav'
import { dateTime } from '../perimeter/format'

function Number({
  value,
  label,
  note,
}: {
  value: number
  label: string
  note: string
}) {
  return (
    <div className="border border-seam px-4 py-4">
      <p className="font-display text-[30px] leading-none text-ivory tabular-nums">{value}</p>
      <p className="mt-2 text-[12px] font-medium text-ivory">{label}</p>
      <p className="mt-1 text-[11px] leading-relaxed text-ash">{note}</p>
    </div>
  )
}

/** Step 5: what happened after publish, from Perimeter's own counts. */
export function ResultPanel({
  appName,
  live,
}: {
  appName: string
  live: MazeStatus
}) {
  const { results, published } = live
  const empty = results.honestReads === 0 && results.trapsServed === 0 && results.flaggedSessions === 0

  return (
    <section aria-labelledby="maze-result-title">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="maze-result-title" className="text-[17px] font-medium tracking-[-0.01em] text-ivory">
          Result
        </h2>
        <button
          type="button"
          onClick={() => navigateTo('live', 'perimeter')}
          className="text-[12px] text-gold underline decoration-gold/50 underline-offset-2 hover:decoration-gold"
        >
          Open Perimeter
        </button>
      </div>

      {!published ? (
        <p className="mt-3 border border-seam px-4 py-3 text-[12px] leading-relaxed text-ash">
          Results appear after the first publish. Nothing has been served for {appName} yet, so there
          are no numbers to show.
        </p>
      ) : (
        <>
          <div className="mt-3 grid gap-3 min-[720px]:grid-cols-3">
            <Number
              value={results.honestReads}
              label="Read the notice files"
              note="Sessions that read what every agent is told."
            />
            <Number
              value={results.trapsServed}
              label="Offered a trap"
              note="Only sessions Perimeter flagged are offered one."
            />
            <Number
              value={results.flaggedSessions}
              label="Flagged sessions"
              note="By what they did, or by an address that misbehaved before."
            />
          </div>
          <p className="mt-3 text-[11px] leading-relaxed text-ash">
            Counted by Perimeter since {results.since ? dateTime(results.since) : 'the first publish'}.
            Real requests, not estimates.
          </p>
          {empty ? (
            <p className="mt-2 max-w-[76ch] text-[12px] leading-relaxed text-ash">
              Nothing has been served yet. No trap has been offered and no session has been
              flagged so far. Leave Perimeter in front and check again after real traffic.
            </p>
          ) : results.trapsServed === 0 ? (
            <p className="mt-2 max-w-[76ch] text-[12px] leading-relaxed text-ash">
              {results.honestReads > 0
                ? 'Sessions are reading the files, but none has been flagged yet, so no trap has been offered.'
                : 'No trap has been offered yet. Only a session Perimeter flags gets one.'}
            </p>
          ) : null}
        </>
      )}

      <div className="mt-4">
        <Button variant="secondary" size="sm" onClick={() => navigateTo('live', 'perimeter')}>
          See sessions in Perimeter
        </Button>
      </div>
    </section>
  )
}
