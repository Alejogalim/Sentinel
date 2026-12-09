import type { MazeStatus, PerimeterOverview } from '../../lib/api'
import { cn } from '../../lib/utils'
import { Button } from '../ui/button'
import { TechnicalDetails } from './ProblemNote'
import { count, leakSentence, publishedLine } from './format'

function CheckRow({
  path,
  status,
  ok,
}: {
  path: string
  status: number
  ok: boolean
}) {
  return (
    <li className="flex flex-wrap items-baseline justify-between gap-2 px-4 py-2.5">
      <code className="min-w-0 break-all font-mono text-[12px] text-ivory">{path}</code>
      <span
        className={cn(
          'shrink-0 text-[11px]',
          ok ? 'text-verdigris' : 'text-gold',
        )}
      >
        {ok ? 'Answered' : 'Did not answer'}
        <span className="ml-1.5 font-mono text-ash">{status || '—'}</span>
      </span>
    </li>
  )
}

/** Step 4: what the outside sees, from the checks the core actually ran. */
export function VerifyPanel({
  live,
  overview,
  refreshing,
  onCheck,
}: {
  live: MazeStatus
  overview: PerimeterOverview | null
  refreshing: boolean
  onCheck: () => void
}) {
  const leaks = live.repo.leaks
  const servedAllOk = live.served.length > 0 && live.served.every((s) => s.ok)
  /** The repo was read, but only in part: it cannot be called clean. */
  const partial = live.repo.checked && live.repo.complete === false && leaks.length === 0
  // An app with no git folder has no tracked files; that is not a failure.
  const repoOk =
    !live.repo.checked ||
    (live.repo.complete !== false && leaks.length === 0 && live.repo.sentinelIgnored)
  const gatewayOk = live.perimeter.connected && (!live.published || live.perimeter.match)
  const allOk = gatewayOk && servedAllOk && repoOk && Boolean(live.published)

  return (
    <section aria-labelledby="maze-verify-title">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="maze-verify-title" className="text-[17px] font-medium tracking-[-0.01em] text-ivory">
          Verify
        </h2>
        <Button variant="ghost" size="sm" onClick={onCheck} loading={refreshing}>
          Check again
        </Button>
      </div>
      <p className="mt-2 max-w-[76ch] text-[12px] leading-relaxed text-ash">
        Three checks, run against the gateway and your repo — not a claim that a copy is impossible.
      </p>

      <div className="mt-4 border border-seam">
        <div className="border-b border-seam px-4 py-2.5">
          <p className="text-[13px] font-medium text-ivory">The proxy in front</p>
        </div>
        <div className="space-y-2 px-4 py-3 text-[12px] leading-relaxed text-ash">
          <p className="flex items-start gap-2">
            <span
              aria-hidden
              className={cn(
                'mt-1.5 size-1.5 shrink-0 rounded-full',
                live.perimeter.connected ? 'bg-verdigris' : 'bg-ash/50',
              )}
            />
            <span>
              {live.perimeter.connected
                ? `Perimeter is in front${live.perimeter.publicUrl ? ` at ${live.perimeter.publicUrl}` : ''}.`
                : 'Perimeter is not in front yet, so nothing is served. The card in Check has the setup.'}
            </span>
          </p>
          {live.published && live.perimeter.connected && !live.perimeter.match && (
            <p className="flex items-start gap-2 text-gold">
              <span aria-hidden className="mt-1.5 size-1.5 shrink-0 rounded-full bg-gold" />
              Perimeter is serving a different version. Publish again, then check again.
            </p>
          )}
          {overview?.status?.bundle && live.published && live.perimeter.match && (
            <p className="text-ash">
              {publishedLine(live.published)} ·{' '}
              {count(overview.status.bundle.decoys, 'trap', 'traps')} loaded
              {overview.status.bundle.verified
                ? ' · the proxy checked the signature.'
                : ' · the signature has not been checked.'}
            </p>
          )}
        </div>
      </div>

      <div className="mt-3 border border-seam">
        <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-seam px-4 py-2.5">
          <p className="text-[13px] font-medium text-ivory">What a visitor can read</p>
          <span className={cn('text-[11px]', servedAllOk ? 'text-verdigris' : 'text-ash')}>
            {live.served.length === 0
              ? 'Nothing checked yet'
              : servedAllOk
                ? 'All answered'
                : 'Waiting for an answer'}
          </span>
        </div>
        {live.served.length === 0 ? (
          <p className="px-4 py-3 text-[12px] leading-relaxed text-ash">
            Nothing has been checked yet. Publish, put Perimeter in front, then check again.
          </p>
        ) : (
          <ul className="divide-y divide-seam/60">
            {live.served.map((s) => (
              <CheckRow key={s.path} path={s.path} status={s.status} ok={s.ok} />
            ))}
          </ul>
        )}
      </div>

      <div className="mt-3 border border-seam">
        <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-seam px-4 py-2.5">
          <p className="text-[13px] font-medium text-ivory">Trap content in your repo</p>
          <span className={cn('text-[11px]', repoOk ? 'text-verdigris' : leaks.length > 0 ? 'text-ember' : 'text-gold')}>
            {!live.repo.checked
              ? 'Not checked'
              : leaks.length > 0
                ? `${count(leaks.length, 'leak', 'leaks')}`
                : partial
                  ? 'Partly checked'
                  : live.repo.sentinelIgnored
                    ? 'Clean'
                    : 'Folder not ignored'}
          </span>
        </div>
        {!live.repo.checked ? (
          <p className="px-4 py-3 text-[12px] leading-relaxed text-ash">
            This app has no source folder inside a git repo, so there are no tracked files to read.
            Add one on the Apps screen if you want this check.
          </p>
        ) : leaks.length > 0 ? (
          <ul className="divide-y divide-seam/60">
            {leaks.map((leak, i) => (
              <li key={`${leak.file}-${leak.line}-${i}`} className="px-4 py-2.5">
                <p className="break-all font-mono text-[11px] text-ivory">
                  {leak.file}
                  {leak.line ? `:${leak.line}` : ''}
                </p>
                <p className="mt-0.5 text-[12px] leading-relaxed text-ember">{leakSentence(leak)}</p>
              </li>
            ))}
          </ul>
        ) : partial ? (
          <p className="px-4 py-3 text-[12px] leading-relaxed text-ash">
            {live.repo.reason?.trim() ||
              'Only part of the repo could be read, so this does not prove there are no leaks.'}
          </p>
        ) : (
          <p className="px-4 py-3 text-[12px] leading-relaxed text-ash">
            {live.repo.sentinelIgnored
              ? 'No trap route or marker is in the files your repo tracks, and the folder that holds trap content is ignored.'
              : 'No trap route or marker is in the files your repo tracks. The folder that holds trap content is not ignored yet — add .sentinel/ to .gitignore so it cannot be committed by accident.'}
          </p>
        )}
      </div>

      <p className="mt-3 flex items-center gap-2 text-[12px] leading-relaxed text-ash">
        <span
          aria-hidden
          className={cn('size-1.5 shrink-0 rounded-full', allOk ? 'bg-verdigris' : 'bg-gold')}
        />
        {allOk
          ? 'The checks that apply here passed: the proxy is in front, the files answer, and the repo is clean.'
          : partial
            ? 'The repo check only covered part of the app, so the rest is not confirmed.'
            : 'One or more checks are still waiting. They update every 10 seconds while this page is open.'}
      </p>

      <TechnicalDetails label="What this does not cover">
        <p>
          A signature proves the files came from you; it does not prove the app cannot be copied.
          These checks cover the gateway, the routes it answers, and the files your repo tracks. They
          do not cover a copy made before Perimeter was in front, or a route only the app itself
          serves.
        </p>
      </TechnicalDetails>
    </section>
  )
}
