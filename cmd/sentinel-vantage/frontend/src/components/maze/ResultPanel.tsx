import type { MazeStatus } from '../../lib/api'
import { Button } from '../ui/button'
import { navigateTo } from '../perimeter/nav'
import { dateTime } from '../perimeter/format'
import { Step } from '../screen/Step'

function Figure({ value, label, note }: { value: number; label: string; note: string }) {
  return (
    <div className="py-4 sm:px-6 sm:py-0 sm:first:pl-0 sm:last:pr-0">
      <p className="font-mono text-[26px] leading-none tabular-nums text-ivory">{value}</p>
      <p className="mt-2 text-[13px] font-medium text-ivory">{label}</p>
      <p className="mt-1 text-[12px] leading-relaxed text-ash">{note}</p>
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
    <Step
      id="maze-step"
      step={5}
      title="Result"
      description="What Perimeter counted for this app since the first publish, from its own records."
      action={
        <Button variant="secondary" size="sm" onClick={() => navigateTo('live', 'perimeter')}>
          See sessions in Perimeter
        </Button>
      }
    >
      {!published ? (
        <p className="text-[13px] leading-relaxed text-ash">
          Results appear after the first publish. Nothing has been served for {appName} yet, so there
          are no numbers to show.
        </p>
      ) : (
        <>
          <div className="grid divide-y divide-seam/60 border-t border-seam/60 sm:grid-cols-3 sm:divide-x sm:divide-y-0 sm:py-5">
            <Figure
              value={results.honestReads}
              label="Read the notice files"
              note="Sessions that read what every agent is told."
            />
            <Figure
              value={results.trapsServed}
              label="Offered a trap"
              note="Only sessions Perimeter flagged are offered one."
            />
            <Figure
              value={results.flaggedSessions}
              label="Flagged sessions"
              note="By what they did, or by an address that misbehaved before."
            />
          </div>
          <p className="border-t border-seam/60 pt-4 text-[12px] leading-relaxed text-ash">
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
    </Step>
  )
}
