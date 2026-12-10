import type { MazeStatus } from '../../lib/api'
import { cn } from '../../lib/utils'
import { AgentLaunch } from '../agent/AgentLaunch'
import { Button } from '../ui/button'
import { Badge } from '../ui/badge'
import { navigateTo } from '../perimeter/nav'
import { dateTime } from '../perimeter/format'
import { Step } from '../screen/Step'

/** Step 1: the gateway question, asked before anything is published. */
export function CheckPanel({
  appId,
  appName,
  hasFolder,
  live,
  done,
}: {
  appId: number
  appName: string
  /** The P-perimeter hand-off needs a source folder to write into. */
  hasFolder: boolean
  live: MazeStatus
  /** True once the gateway is in front, so the flow has moved past this step. */
  done: boolean
}) {
  if (!live.perimeter.connected) {
    return (
      <Step
        id="maze-step"
        step={1}
        title="Put Perimeter in front"
        description={`Tell every agent the truth about ${appName}, and give a flagged session a dead end. Until it sits in front of ${appName}, nothing on this page reaches a visitor. Sentinel can write the setup into your repo, or you can do it yourself.`}
        action={
          <>
            <Badge tone="ash">Perimeter not in front</Badge>
            <AgentLaunch
              appId={appId}
              items={['P-perimeter']}
              label="Set up with my agent"
              size="md"
              align="start"
              disabled={!hasFolder}
            />
            <Button variant="secondary" onClick={() => navigateTo('live', 'perimeter')}>
              Open Perimeter
            </Button>
          </>
        }
        done={done}
      >
        {!hasFolder && (
          <p className="text-[12px] leading-relaxed text-ash">
            Add {appName}’s source folder on the Apps screen to let your agent do this.
          </p>
        )}
        <p className={cn('text-[12px] leading-relaxed text-ash', !hasFolder && 'mt-3')}>
          Nothing is written by Sentinel itself. The agent writes the steps; Sentinel keeps the keys
          and the publish.
        </p>
      </Step>
    )
  }

  const serving = live.perimeter.servingSignedAt
  const mismatch = Boolean(live.published && !live.perimeter.match)
  return (
    <Step
      id="maze-step"
      step={1}
      title={`Perimeter is in front of ${appName}`}
      description="Tell every agent the truth about this app and give a flagged session a dead end. Visitors reach it through Perimeter, so the files and traps you publish are what they get."
      action={
        <>
          <Badge tone="verdigris">Perimeter in front</Badge>
          <Button variant="secondary" size="sm" onClick={() => navigateTo('live', 'perimeter')}>
            Open Perimeter
          </Button>
        </>
      }
      done={done}
    >
      <div className="space-y-1.5 text-[13px] leading-relaxed text-ash">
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
    </Step>
  )
}
