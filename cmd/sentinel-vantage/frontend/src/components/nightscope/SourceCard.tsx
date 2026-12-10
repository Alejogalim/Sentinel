import { AppWindow, Code2, GitFork, Globe2, type LucideIcon } from 'lucide-react'
import { Badge } from '../ui/badge'
import { Button } from '../ui/button'
import { Card } from '../ui/card'
import { cn } from '../../lib/utils'
import type { SourceCardData, SourceState } from '../../lib/nightscopeSources'
import { SOURCE_STATE_LABEL } from '../../lib/nightscopeSources'

const ICONS: Record<string, LucideIcon> = {
  github: Code2,
  'github-repos': GitFork,
  itunes: AppWindow,
  web: Globe2,
}

const BADGES: Record<SourceState, { label: string; tone: 'gold' | 'ash' | 'amber' }> = {
  watching: { label: SOURCE_STATE_LABEL.watching, tone: 'gold' },
  'needs-key': { label: SOURCE_STATE_LABEL['needs-key'], tone: 'amber' },
  'needs-marks': { label: SOURCE_STATE_LABEL['needs-marks'], tone: 'amber' },
  locked: { label: SOURCE_STATE_LABEL.locked, tone: 'amber' },
  paused: { label: SOURCE_STATE_LABEL.paused, tone: 'ash' },
  off: { label: SOURCE_STATE_LABEL.off, tone: 'ash' },
  error: { label: SOURCE_STATE_LABEL.error, tone: 'amber' },
  unknown: { label: SOURCE_STATE_LABEL.unknown, tone: 'ash' },
}

/** One place Nightscope looks, with its own setup, result and on/off switch. */
export function SourceCard({
  data,
  busy,
  lastSource,
  onToggle,
  onSetup,
  onOpenTripwire,
  onStartTrial,
  onOpenOverclock,
  trialAvailable,
  onShowLastSweep,
  onShowHits,
}: {
  data: SourceCardData
  busy: boolean
  /** Disable turning this one off when it is the only source enabled. */
  lastSource: boolean
  onToggle: () => void
  onSetup: () => void
  onOpenTripwire: () => void
  onStartTrial: () => void
  onOpenOverclock: () => void
  trialAvailable: boolean
  onShowLastSweep: () => void
  onShowHits: () => void
}) {
  const Icon = ICONS[data.name] ?? Globe2
  const badge = BADGES[data.state]
  const reasonID = `source-${data.name}-reason`
  const active = data.state === 'watching'

  const action: { label: string; run: () => void } | null =
    data.state === 'needs-key'
      ? {
          label: data.setup === 'github' ? 'Add GitHub token' : 'Add Brave key',
          run: onSetup,
        }
      : data.state === 'needs-marks'
        ? { label: 'Open Tripwire', run: onOpenTripwire }
          : data.state === 'locked'
            ? {
                label: trialAvailable ? 'Start free trial' : 'Open Overclock',
                run: trialAvailable ? onStartTrial : onOpenOverclock,
              }
            : data.state === 'off'
              ? { label: 'Turn on', run: onToggle }
              : data.state === 'error'
                ? {
                    label: data.setup ? 'Fix source' : 'View last sweep',
                    run: data.setup ? onSetup : onShowLastSweep,
                  }
                : data.state === 'paused'
                  ? { label: 'View last sweep', run: onShowLastSweep }
                : data.state === 'watching'
                  ? {
                      label: data.name === 'itunes' ? 'View lookalikes' : 'Manage',
                      run: data.name === 'itunes' ? onShowHits : onSetup,
                    }
                  : null

  return (
    <Card
      className={cn(
        'flex h-full flex-col p-5',
        active ? 'border-gold/30' : 'border-seam',
      )}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex min-w-0 items-start gap-3">
          <span
            aria-hidden
            className={cn(
              'grid size-9 shrink-0 place-items-center border bg-void',
              active ? 'border-gold/40 text-gold' : 'border-seam text-ash',
            )}
          >
            <Icon className="size-4" strokeWidth={1.5} />
          </span>
          <div className="min-w-0">
            <h3 className="text-sm font-medium text-ivory">{data.label}</h3>
            <p className="mt-0.5 text-[11px] text-ash-dim">
              {data.finds}
            </p>
          </div>
        </div>
        <Badge tone={badge.tone}>{badge.label}</Badge>
      </div>

      <p className="mt-3 text-[13px] leading-[1.55] text-ash">{data.searches}</p>

      <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-ash-dim">
        <span>
          {data.lastSearched === undefined
            ? 'not searched yet'
            : data.lastSearched
              ? `${data.lastHits ?? 0} hit${data.lastHits === 1 ? '' : 's'} last sweep`
              : 'not searched last sweep'}
        </span>
        <span aria-hidden>·</span>
        <span>
          {data.totalHits} found so far
        </span>
        {data.name === 'itunes' && (
          <>
            <span aria-hidden>·</span>
            <span>lookalike leads</span>
          </>
        )}
      </div>

      <p id={reasonID} className="mt-2 text-[11px] leading-snug text-ash/80">
        {data.reason}
      </p>

      {data.error && (
        <details className="mt-2 text-[11px] text-ash/80">
          <summary className="cursor-pointer text-ash hover:text-ivory">
            Why the last search failed
          </summary>
          <p className="mt-1 break-words font-mono text-[10px] leading-relaxed text-ash/70">
            {data.error}
          </p>
        </details>
      )}

      <div className="mt-auto flex flex-wrap items-end justify-between gap-3 pt-4">
        {action ? (
          <Button
            variant="secondary"
            size="sm"
            onClick={action.run}
            aria-describedby={reasonID}
          >
            {action.label}
          </Button>
        ) : (
          <span className="text-[11px] text-ash-dim">
            {data.state === 'unknown' ? 'Reading settings…' : 'No action needed'}
          </span>
        )}
        <button
          type="button"
          role="switch"
          aria-checked={data.enabled}
          aria-label={`Search ${data.label}`}
          aria-describedby={reasonID}
          disabled={busy || (data.enabled && lastSource)}
          title={
            data.enabled && lastSource
              ? 'Keep at least one source on'
              : `Turn ${data.label} ${data.enabled ? 'off' : 'on'}`
          }
          onClick={onToggle}
          className={cn(
            'relative h-5 w-9 shrink-0 rounded-full transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold disabled:cursor-not-allowed disabled:opacity-50',
            data.enabled ? 'bg-gold' : 'bg-ash/40 ring-1 ring-ash/40',
          )}
        >
          <span
            aria-hidden
            className={cn(
              'absolute top-0.5 size-4 rounded-full bg-void transition-transform',
              data.enabled ? 'left-[1.125rem]' : 'left-0.5',
            )}
          />
        </button>
      </div>
    </Card>
  )
}
