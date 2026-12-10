import { type PerimeterOverview } from '../../lib/api'
import { cn } from '../../lib/utils'
import { Badge } from '../ui/badge'
import { ago, dateTime, num } from './format'

/**
 * Body of Perimeter's first step: what is protecting the app right now. Small
 * facts are chips or one muted line, never stat blocks. A gateway that is not
 * connected is the headline, with the reason, instead of zeroes.
 */
export function ProtectionStrip({
  overview,
  loading,
}: {
  overview: PerimeterOverview | null
  loading: boolean
}) {
  if (loading && !overview) {
    return (
      <p role="status" className="text-[13px] text-ash">
        Reading the gateway…
      </p>
    )
  }

  if (!overview) return null

  const { status, target, connected } = overview
  const up = Boolean(connected && status?.upstreamUp)
  const unreachable = target?.lastError ? ` (${target.lastError})` : ''

  if (!connected || !status) {
    return (
      <div className="space-y-2">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[15px] text-ivory">
          <Badge tone="amber">Not connected</Badge>
          <span className="font-medium">Nothing is in front of this app</span>
        </div>
        <p className="text-[13px] text-ash">
          {target ? (
            <>
              {target.kind === 'local' ? 'local gateway' : target.adminUrl || 'no address yet'}
              {unreachable}
            </>
          ) : (
            'no gateway is set up for this app yet'
          )}
        </p>
        <p className="text-[12px] text-ash-dim">
          {target?.lastOkAt
            ? `Last answered ${ago(target.lastOkAt)} ago.`
            : 'Perimeter runs next to the app on its server. Set it up below.'}
        </p>
      </div>
    )
  }

  const bundle = status.bundle
  const bundleWord = bundle.verified
    ? 'verified'
    : bundle.source === 'honest-only'
      ? 'honest-only'
      : 'unverified'
  const since = status.startedAt ? dateTime(status.startedAt) : '—'
  const l = status.last15m

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2 text-[15px] text-ivory">
        <Badge tone={up ? 'verdigris' : 'amber'}>{up ? 'Connected' : 'App not answering'}</Badge>
        <span>
          Protecting <span className="font-medium">{status.app || 'this app'}</span>
        </span>
        <Badge tone={bundle.verified ? 'verdigris' : 'ash'}>Bundle {bundleWord}</Badge>
        <span className="text-[12px] text-ash-dim">Since {since}</span>
      </div>
      <p className="flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[12px]">
        <span className={cn('min-w-0 break-all', status.publicUrl ? 'text-ash' : 'text-amber')}>
          {status.publicUrl || 'set public URL'}
        </span>
        <span aria-hidden className="text-ash-dim">
          →
        </span>
        <span className="min-w-0 break-all text-ash">{status.upstream}</span>
      </p>
      <p className="text-[12px] text-ash">
        <span className="font-mono text-ivory">{num(l.requests)}</span> requests ·{' '}
        <span className="font-mono text-ivory">{num(l.clients)}</span> clients ·{' '}
        <span className="font-mono text-ivory">{num(l.records)}</span> records ·{' '}
        <span className="font-mono text-ivory">{num(l.stopped)}</span> stopped ·{' '}
        <span className="font-mono text-ivory">{num(l.marks)}</span> marks, last 15 min
      </p>
      {!status.upstreamUp && (
        <p className="text-[12px] text-amber">
          The app behind the gateway is not answering. Visitors see the error; the gateway keeps
          watching.
        </p>
      )}
      {l.attacks > 0 && (
        <p className="text-[12px] text-ember">
          <span className="font-mono">{num(l.attacks)}</span>{' '}
          {l.attacks === 1 ? 'attack' : 'attacks'} refused in the last 15 minutes.
        </p>
      )}
    </div>
  )
}
