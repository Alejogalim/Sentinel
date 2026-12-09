import { useMemo, useState } from 'react'
import type { PerimeterClient } from '../../lib/api'
import { cn } from '../../lib/utils'
import { STATE_DOT, STATE_LABEL, needsAttention } from './clientState'
import { ago, budgetPct, num, shortId } from './format'

export type PerimeterWindow = '15m' | '1h' | '24h' | '7d'
export const PERIMETER_WINDOWS: PerimeterWindow[] = ['15m', '1h', '24h', '7d']

/**
 * Who the gateway is serving, as a windowed census. Default is the last fifteen
 * minutes and "Needs attention"; visitors (nothing flagged, nothing stopped) fold
 * into one row so the clients that matter are the ones with detail on screen.
 */
export function ClientsPanel({
  clients,
  window,
  onWindowChange,
  loading,
  error,
  onRetry,
  onOpen,
  selectedId,
}: {
  clients: PerimeterClient[]
  window: PerimeterWindow
  onWindowChange: (w: PerimeterWindow) => void
  loading: boolean
  error: string | null
  onRetry: () => void
  onOpen: (id: string) => void
  selectedId: string | null
}) {
  const [filter, setFilter] = useState<'attention' | 'all'>('attention')
  const [query, setQuery] = useState('')
  const [showVisitors, setShowVisitors] = useState(false)

  const q = query.trim().toLowerCase()
  const searched = useMemo(
    () =>
      clients.filter((c) => {
        if (filter === 'attention' && !needsAttention(c.state)) return false
        if (!q) return true
        return (
          c.uaLabel.toLowerCase().includes(q) ||
          c.ua.toLowerCase().includes(q) ||
          c.id.toLowerCase().includes(q)
        )
      }),
    [clients, filter, q],
  )

  const visitors = searched.filter((c) => c.state === 'visitor')
  const shown = searched.filter((c) => c.state !== 'visitor')
  const visitorOpen = showVisitors || q !== ''

  return (
    <section aria-labelledby="clients-title" className="border border-seam/60">
      <div className="flex flex-wrap items-center gap-3 px-4 py-3">
        <h2 id="clients-title" className="text-[13px] font-semibold text-ivory">
          Clients
        </h2>
        <span className="text-[11px] text-ash-dim">
          {loading && clients.length === 0
            ? 'reading…'
            : `${num(clients.length)} in the last ${window}`}
        </span>

        <div role="group" aria-label="Window" className="ml-auto flex flex-wrap gap-1">
          {PERIMETER_WINDOWS.map((w) => {
            const active = window === w
            return (
              <button
                key={w}
                type="button"
                aria-pressed={active}
                onClick={() => onWindowChange(w)}
                className={cn(
                  'rounded border px-2.5 py-1 text-[11px] transition-colors',
                  active
                    ? 'border-gold/60 bg-raised text-ivory'
                    : 'border-seam text-ash hover:border-gold/40 hover:text-ivory',
                )}
              >
                {w}
              </button>
            )
          })}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 px-4 pb-3">
        <div role="group" aria-label="Client filter" className="flex gap-1">
          {(
            [
              ['attention', 'Needs attention'],
              ['all', 'All'],
            ] as const
          ).map(([id, label]) => {
            const active = filter === id
            return (
              <button
                key={id}
                type="button"
                aria-pressed={active}
                onClick={() => setFilter(id)}
                className={cn(
                  'rounded border px-2.5 py-1 text-[11px] transition-colors',
                  active
                    ? 'border-gold/60 bg-raised text-ivory'
                    : 'border-seam text-ash hover:border-gold/40 hover:text-ivory',
                )}
              >
                {label}
              </button>
            )
          })}
        </div>
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search by user agent or id"
          aria-label="Search clients"
          className="h-8 w-56 max-w-full rounded border border-ash/40 bg-void px-2.5 text-[12px] text-ivory placeholder:text-ash"
        />
      </div>

      {error && (
        <p role="alert" className="border-t border-seam/60 px-4 py-3 text-[12px] text-ember">
          {error}{' '}
          <button
            type="button"
            onClick={onRetry}
            className="min-h-6 text-gold underline decoration-gold/50 underline-offset-2 hover:decoration-gold"
          >
            Try again
          </button>
        </p>
      )}

      {loading && clients.length === 0 && !error && (
        <p role="status" className="border-t border-seam/60 px-4 py-3 text-[12px] text-ash">
          Reading clients…
        </p>
      )}

      {!loading && !error && clients.length === 0 && (
        <p className="border-t border-seam/60 px-4 py-4 text-[12px] leading-[1.55] text-ash">
          No traffic in the last {window}. Visitors appear here as soon as they reach your app.
        </p>
      )}

      {clients.length > 0 && shown.length === 0 && visitors.length === 0 && !error && (
        <p className="border-t border-seam/60 px-4 py-4 text-[12px] text-ash">
          {q
            ? 'No client matches that search.'
            : 'Nothing needs attention in this window. Switch to All to see every client.'}
        </p>
      )}

      {shown.length > 0 && (
        <ul aria-label="Clients" className="border-t border-seam/60">
          {shown.map((c) => (
            <ClientRow
              key={c.id}
              client={c}
              selected={selectedId === c.id}
              onOpen={() => onOpen(c.id)}
            />
          ))}
        </ul>
      )}

      {visitors.length > 0 && (
        <div className="border-t border-seam/60">
          <button
            type="button"
            aria-expanded={visitorOpen}
            onClick={() => setShowVisitors((v) => !v)}
            className="flex w-full items-center gap-2 px-4 py-2 text-left text-[12px] text-ash transition-colors hover:bg-raised/40 hover:text-ivory"
          >
            <span aria-hidden className="size-1.5 rounded-full bg-ash/40" />
            <span>
              {num(visitors.length)} {visitors.length === 1 ? 'visitor' : 'visitors'}
            </span>
            <span className="text-ash-dim">
              {visitorOpen ? '· hide' : '· nothing flagged, nothing stopped'}
            </span>
          </button>
          {visitorOpen && (
            <ul aria-label="Visitors" className="border-t border-seam/40">
              {visitors.map((c) => (
                <ClientRow
                  key={c.id}
                  client={c}
                  selected={selectedId === c.id}
                  onOpen={() => onOpen(c.id)}
                />
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  )
}

function ClientRow({
  client,
  selected,
  onOpen,
}: {
  client: PerimeterClient
  selected: boolean
  onOpen: () => void
}) {
  const why = client.why?.[0] ?? ''
  const records = client.records ?? 0
  const budget = client.budget ?? 0
  const stopped = client.state === 'stopped'

  return (
    <li>
      <button
        type="button"
        onClick={onOpen}
        aria-haspopup="dialog"
        aria-current={selected ? 'true' : undefined}
        className={cn(
          'w-full px-4 py-2.5 text-left transition-colors',
          selected ? 'bg-raised/70' : 'hover:bg-raised/40',
        )}
      >
        <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span aria-hidden className={cn('size-2 shrink-0 rounded-full', STATE_DOT[client.state])} />
          <span className="min-w-0 max-w-[16rem] truncate text-[13px] text-ivory">
            {client.uaLabel || client.ua || 'Unknown client'}
          </span>
          <span className="font-mono text-[11px] text-ash-dim">{shortId(client.id)}</span>
          <span
            className={cn(
              'text-[10px] uppercase tracking-wide',
              stopped ? 'text-ember' : client.state === 'allowed' ? 'text-verdigris' : 'text-ash',
            )}
          >
            {STATE_LABEL[client.state]}
          </span>
          {client.marksServed > 0 && (
            <span className="text-[10px] uppercase tracking-wide text-amber">
              {num(client.marksServed)} {client.marksServed === 1 ? 'mark' : 'marks'}
            </span>
          )}
          {client.attacks > 0 && (
            <span className="text-[10px] uppercase tracking-wide text-ember">
              {num(client.attacks)} {client.attacks === 1 ? 'attack' : 'attacks'}
            </span>
          )}
          <span className="ml-auto shrink-0 text-[11px] text-ash-dim">{ago(client.lastSeen)}</span>
        </span>

        <span className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="flex shrink-0 items-center gap-2">
            <span aria-hidden className="block h-1 w-24 overflow-hidden bg-seam/70">
              <span
                className={cn('block h-full', stopped ? 'bg-ember' : 'bg-gold')}
                style={{ width: `${budgetPct(records, budget)}%` }}
              />
            </span>
            <span className="font-mono text-[11px] tabular-nums text-ash">
              {num(records)} / {budget > 0 ? num(budget) : '—'} records
            </span>
          </span>
          {client.lastPath && (
            <span className="min-w-0 max-w-[24rem] truncate font-mono text-[11px] text-ash-dim">
              {client.lastPath}
            </span>
          )}
          {why && <span className="min-w-0 flex-1 truncate text-[11px] text-ash">{why}</span>}
        </span>
      </button>
    </li>
  )
}
