import { type PerimeterOverview } from '../../lib/api'
import { ago, dateTime, num } from './format'

/**
 * The one line that says what is protecting the app right now, followed by the
 * last fifteen minutes. Every number comes from the gateway's /status; a gateway
 * that is not connected is the top line, with the reason, instead of zeroes.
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
      <p role="status" className="border-t border-seam/60 pt-3 text-[12px] text-ash">
        Reading the gateway…
      </p>
    )
  }

  if (!overview) return null

  const { status, target, connected } = overview
  const up = Boolean(connected && status?.upstreamUp)
  const dot = !connected ? 'bg-ember' : up ? 'bg-verdigris' : 'bg-ember'
  const unreachable = target?.lastError ? ` (${target.lastError})` : ''

  if (!connected || !status) {
    return (
      <section aria-label="Protection" className="border-t border-seam/60 pt-3">
        <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px] text-ivory">
          <span aria-hidden className={`size-2 shrink-0 rounded-full ${dot}`} />
          <span className="font-medium">Not connected</span>
          {target ? (
            <span className="text-ash">
              {target.kind === 'local' ? 'local gateway' : target.adminUrl || 'no address yet'}
              {unreachable}
            </span>
          ) : (
            <span className="text-ash">no gateway is set up for this app yet</span>
          )}
        </p>
        <p className="mt-1 text-[12px] text-ash">
          {target?.lastOkAt
            ? `Last answered ${ago(target.lastOkAt)} ago.`
            : 'Perimeter runs next to the app on its server. Set it up below.'}
        </p>
      </section>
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
    <section aria-label="Protection" className="border-t border-seam/60 pt-3">
      <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px] text-ivory">
        <span aria-hidden className={`size-2 shrink-0 rounded-full ${dot}`} />
        <span>
          Protecting <span className="font-medium">{status.app || 'this app'}</span>
        </span>
        <span
          className={`min-w-0 break-all font-mono text-[12px] ${
            status.publicUrl ? 'text-ash' : 'text-ember'
          }`}
        >
          {status.publicUrl || 'set public URL'}
        </span>
        <span aria-hidden className="text-ash-dim">
          →
        </span>
        <span className="min-w-0 break-all font-mono text-[12px] text-ash">{status.upstream}</span>
        <span className="text-ash-dim">·</span>
        <span className={bundle.verified ? 'text-verdigris' : 'text-ash'}>bundle {bundleWord}</span>
        <span className="text-ash-dim">·</span>
        <span className="text-ash">since {since}</span>
      </p>
      {!status.upstreamUp && (
        <p className="mt-1 text-[12px] text-ember">
          The app behind the gateway is not answering. Visitors see the error; the gateway keeps
          watching.
        </p>
      )}
      <p className="mt-1 text-[12px] text-ash">
        Last 15 min: <span className="font-mono text-ivory">{num(l.clients)}</span> clients ·{' '}
        <span className="font-mono text-ivory">{num(l.requests)}</span> requests ·{' '}
        <span className="font-mono text-ivory">{num(l.records)}</span> records served ·{' '}
        <span className={l.stopped > 0 ? 'font-mono text-ember' : 'font-mono text-ivory'}>
          {num(l.stopped)}
        </span>{' '}
        stopped · <span className="font-mono text-ivory">{num(l.marks)}</span> marks
        {l.attacks > 0 && (
          <>
            {' '}
            · <span className="font-mono text-ember">{num(l.attacks)}</span> attacks
          </>
        )}
      </p>
    </section>
  )
}
