import type { MazeStatus } from '../../lib/api'
import { cn } from '../../lib/utils'
import { AgentLaunch } from '../agent/AgentLaunch'
import { Button } from '../ui/button'
import { navigateTo } from '../perimeter/nav'
import { dateTime } from '../perimeter/format'
import { count, publishedLine } from './format'

/** The app's name, what is published, and whether Perimeter is in front of it. */
export function StatusHero({ appName, live }: { appName: string; live: MazeStatus }) {
  const published = live.published
  return (
    <section aria-labelledby="maze-hero-title" className="border border-seam px-6 py-6 min-[720px]:px-8">
      <p className="text-[10px] uppercase tracking-[0.08em] text-ash-dim">Agent surface</p>
      <h2
        id="maze-hero-title"
        className="mt-2 break-words font-display text-[30px] leading-[1.15] tracking-[-0.01em] text-ivory min-[720px]:text-[36px]"
      >
        {appName}
      </h2>
      <p className="mt-3 max-w-[64ch] text-[14px] leading-relaxed text-ash">
        Tell every agent the truth about {appName}, and give a flagged session a dead end. Nothing
        is written into your app unless you hand it to your agent.
      </p>
      <div className="mt-5 flex flex-wrap items-center gap-x-6 gap-y-2 text-[12px]">
        <span className="flex items-center gap-2 text-ash">
          <span
            aria-hidden
            className={cn('size-1.5 rounded-full', published ? 'bg-verdigris' : 'bg-ash/50')}
          />
          <span className="text-ivory">{publishedLine(published)}</span>
          {published && (
            <span className="text-ash">
              {count(published.honest, 'file', 'files')} · {count(published.traps, 'trap', 'traps')}
            </span>
          )}
        </span>
        <span className="flex items-center gap-2 text-ash">
          <span
            aria-hidden
            className={cn(
              'size-1.5 rounded-full',
              live.perimeter.connected ? 'bg-verdigris' : 'bg-ash/50',
            )}
          />
          {live.perimeter.connected ? 'Perimeter is in front' : 'Perimeter is not in front'}
        </span>
      </div>
    </section>
  )
}

/** Step 1: the gateway question, asked before anything is published. */
export function CheckPanel({
  appId,
  appName,
  hasFolder,
  live,
}: {
  appId: number
  appName: string
  /** The P-perimeter hand-off needs a source folder to write into. */
  hasFolder: boolean
  live: MazeStatus
}) {
  if (!live.perimeter.connected) {
    return (
      <section aria-labelledby="maze-perimeter-title" className="border border-gold/40 px-6 py-5">
        <h2 id="maze-perimeter-title" className="text-[17px] font-medium tracking-[-0.01em] text-ivory">
          Put Perimeter in front
        </h2>
        <p className="mt-2 max-w-[68ch] text-[13px] leading-relaxed text-ash">
          Perimeter is the proxy that serves these files and the traps. Until it sits in front of{' '}
          {appName}, nothing on this page reaches a visitor. Sentinel can write the setup into your
          repo, or you can do it yourself.
        </p>
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <AgentLaunch
            appId={appId}
            items={['P-perimeter']}
            label="Set up with my agent"
            size="md"
            disabled={!hasFolder}
          />
          <Button variant="secondary" onClick={() => navigateTo('live', 'perimeter')}>
            Open Perimeter
          </Button>
        </div>
        {!hasFolder && (
          <p className="mt-2 text-[11px] leading-relaxed text-ash">
            Add {appName}’s source folder on the Apps screen to let your agent do this.
          </p>
        )}
        <p className="mt-3 text-[11px] leading-relaxed text-ash">
          Nothing is written by Sentinel itself. The agent writes the steps; Sentinel keeps the keys
          and the publish.
        </p>
      </section>
    )
  }

  const serving = live.perimeter.servingSignedAt
  const mismatch = Boolean(live.published && !live.perimeter.match)
  return (
    <section aria-labelledby="maze-perimeter-title" className="border border-seam px-6 py-5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="maze-perimeter-title" className="text-[17px] font-medium tracking-[-0.01em] text-ivory">
          Perimeter is in front of {appName}
        </h2>
        <button
          type="button"
          onClick={() => navigateTo('live', 'perimeter')}
          className="text-[12px] text-gold underline decoration-gold/50 underline-offset-2 hover:decoration-gold"
        >
          Open Perimeter
        </button>
      </div>
      <div className="mt-3 space-y-1.5 text-[13px] leading-relaxed text-ash">
        {live.perimeter.publicUrl && (
          <p>
            Visitors arrive at{' '}
            <code className="break-all font-mono text-[12px] text-ivory">
              {live.perimeter.publicUrl}
            </code>
            .
          </p>
        )}
        <p className="flex items-start gap-2">
          <span
            aria-hidden
            className={cn('mt-1.5 size-1.5 shrink-0 rounded-full', mismatch ? 'bg-amber' : 'bg-verdigris')}
          />
          <span>
            {mismatch
              ? 'Perimeter is serving a different version. Publish again to bring it up to date.'
              : live.published
                ? serving
                  ? `Serving the version published ${dateTime(serving)}.`
                  : 'Serving the latest version Sentinel published.'
                : 'Nothing is published yet, so there is nothing to serve.'}
          </span>
        </p>
      </div>
    </section>
  )
}
