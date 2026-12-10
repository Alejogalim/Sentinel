import { useMemo, useState } from 'react'
import type { PerimeterClient } from '../../lib/api'
import { cn } from '../../lib/utils'
import { Badge } from '../ui/badge'
import { Callout } from '../screen/Callout'
import { inputClass } from '../screen/fields'
import { GroupedTable, RowPrimary, type GroupedRow, type RowGroup } from '../screen/GroupedTable'
import { Segmented } from '../screen/Segmented'
import { STATE_LABEL, STATE_TONE, needsAttention } from './clientState'
import { ago, budgetPct, num, shortId } from './format'

export type PerimeterWindow = '15m' | '1h' | '24h' | '7d'
export const PERIMETER_WINDOWS: PerimeterWindow[] = ['15m', '1h', '24h', '7d']

/** One client as a table row: the name opens its drawer; the state chip says where it stands. */
function clientRow(client: PerimeterClient, selected: boolean, onOpen: () => void): GroupedRow {
  const why = client.why?.[0] ?? ''
  const records = client.records ?? 0
  const budget = client.budget ?? 0
  const counts = [
    client.marksServed > 0 ? `${num(client.marksServed)} ${client.marksServed === 1 ? 'mark' : 'marks'}` : '',
    client.attacks > 0 ? `${num(client.attacks)} ${client.attacks === 1 ? 'attack' : 'attacks'}` : '',
  ]
    .filter(Boolean)
    .join(' · ')
  return {
    key: client.id,
    primary: (
      <button
        type="button"
        onClick={onOpen}
        aria-haspopup="dialog"
        aria-current={selected ? 'true' : undefined}
        className="block min-h-10 w-full text-left"
      >
        <RowPrimary value={client.uaLabel || client.ua || 'Unknown client'} sub={shortId(client.id)} mono={false} />
      </button>
    ),
    detail: (
      <>
        <span className="flex items-center gap-2">
          <span aria-hidden className="block h-1 w-24 overflow-hidden bg-seam/70">
            <span
              className={cn('block h-full', client.state === 'stopped' ? 'bg-ember' : 'bg-gold')}
              style={{ width: `${budgetPct(records, budget)}%` }}
            />
          </span>
          <span className="font-mono text-[11px] tabular-nums text-ash">
            {num(records)} / {budget > 0 ? num(budget) : '—'} records
          </span>
        </span>
        {client.lastPath && (
          <span className="mt-1 block truncate font-mono text-[11px] text-ash-dim">{client.lastPath}</span>
        )}
        {(why || counts) && (
          <span className="mt-0.5 block text-[11px] text-ash">{[why, counts].filter(Boolean).join(' · ')}</span>
        )}
      </>
    ),
    status: (
      <>
        <Badge tone={STATE_TONE[client.state]}>{STATE_LABEL[client.state]}</Badge>
        <span className="text-[11px] text-ash-dim">{ago(client.lastSeen)}</span>
      </>
    ),
  }
}

/** Clients grouped by their state, in the order the core returned them. */
function groupClients(list: PerimeterClient[], selectedId: string | null, onOpen: (id: string) => void): RowGroup[] {
  const groups = new Map<string, RowGroup>()
  for (const c of list) {
    let group = groups.get(c.state)
    if (!group) {
      group = { key: c.state, label: STATE_LABEL[c.state], rows: [] }
      groups.set(c.state, group)
    }
    group.rows.push(clientRow(c, selectedId === c.id, () => onOpen(c.id)))
  }
  return [...groups.values()]
}

const COLUMNS: [string, string, string] = ['Client', 'Records and last path', 'Status']

/**
 * Who the gateway is serving, as a windowed census. Default is the last fifteen
 * minutes and "Needs attention"; visitors (nothing flagged, nothing stopped) fold
 * into one toggle so the clients that matter are the ones on screen.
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
    <>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Segmented label="Window" value={window} options={PERIMETER_WINDOWS} onChange={onWindowChange} />
        <Segmented
          label="Client filter"
          value={filter}
          options={[
            { value: 'attention', label: 'Needs attention' },
            { value: 'all', label: 'All' },
          ]}
          onChange={setFilter}
        />
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search by user agent or id"
          aria-label="Search clients"
          className={cn(inputClass, 'min-w-0 flex-1 sm:w-64 sm:flex-none md:h-8')}
        />
      </div>

      {error && (
        <Callout tone="ember" role="alert" className="mb-3">
          {error}{' '}
          <button
            type="button"
            onClick={onRetry}
            className="min-h-10 text-gold underline decoration-gold/50 underline-offset-2 hover:decoration-gold md:min-h-6"
          >
            Try again
          </button>
        </Callout>
      )}

      {loading && clients.length === 0 && !error && (
        <p role="status" className="text-[12px] text-ash">
          Reading clients…
        </p>
      )}

      {!loading && !error && clients.length === 0 && (
        <p className="text-[13px] leading-[1.55] text-ash">
          No traffic in the last {window}. Visitors appear here as soon as they reach your app.
        </p>
      )}

      {clients.length > 0 && shown.length === 0 && visitors.length === 0 && !error && (
        <p className="text-[13px] text-ash">
          {q
            ? 'No client matches that search.'
            : 'Nothing needs attention in this window. Switch to All to see every client.'}
        </p>
      )}

      {shown.length > 0 && (
        <GroupedTable
          caption="Clients"
          columns={COLUMNS}
          groups={groupClients(shown, selectedId, onOpen)}
        />
      )}

      {visitors.length > 0 && (
        <div className="mt-2">
          <button
            type="button"
            aria-expanded={visitorOpen}
            onClick={() => setShowVisitors((v) => !v)}
            className="flex min-h-10 w-full items-center gap-2 text-left text-[12px] text-ash transition-colors hover:text-ivory"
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
            <GroupedTable
              caption="Visitors"
              columns={COLUMNS}
              groups={groupClients(visitors, selectedId, onOpen)}
            />
          )}
        </div>
      )}
    </>
  )
}
