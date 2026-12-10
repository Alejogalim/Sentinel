import { Badge } from '../ui/badge'
import type { Canary, MarkCheck } from '../../lib/api'
import { KIND_ORDER, kindLabel, statusChip } from './kinds'

/** A checked mark's own words, matched to the row by value. */
type Checked = Map<string, MarkCheck>

/**
 * A record mark's own name, read from its row: the value beside a long id says
 * what the row is, which is what a person recognises a catalogue entry by. The
 * field is whichever string in the row is not the id, preferring the ones apps
 * use for a title.
 */
function recordName(body: string | undefined, id: string): string {
  if (!body) return ''
  let row: Record<string, unknown>
  try {
    const parsed: unknown = JSON.parse(body)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return ''
    row = parsed as Record<string, unknown>
  } catch {
    return ''
  }
  const preferred = ['name', 'title', 'label', 'product', 'description']
  for (const key of preferred) {
    const v = row[key]
    if (typeof v === 'string' && v && v !== id) return v
  }
  for (const key of Object.keys(row)) {
    const v = row[key]
    if (typeof v === 'string' && v && v !== id) return v
  }
  return ''
}

/**
 * The marks, grouped by kind under their friendly names. The value is the only
 * thing that travels; `placement` says where it belongs, and the chip says what
 * the last check found. Nothing here is a promise: a mark with no check reads
 * "New".
 */
export function MarksTable({
  canaries,
  appName,
  checked,
}: {
  canaries: Canary[]
  appName: string
  /** Verdicts from the last check, by value. Empty before the first check. */
  checked?: Checked
}) {
  const groups = new Map<string, Canary[]>()
  for (const c of canaries) {
    const kind = typeof c.kind === 'string' && c.kind ? c.kind : 'function'
    const list = groups.get(kind)
    if (list) list.push(c)
    else groups.set(kind, [c])
  }
  const order = (kind: string) => {
    const i = KIND_ORDER.indexOf(kind)
    return i === -1 ? KIND_ORDER.length : i
  }
  const ordered = [...groups.entries()].sort(
    (a, b) => order(a[0]) - order(b[0]) || a[0].localeCompare(b[0]),
  )

  return (
    <div className="scroll-thin overflow-x-auto">
      {/* Explicit roles keep the table a table for assistive tech when a phone lays its rows out as blocks. */}
      <table role="table" className="w-full border-collapse text-left text-sm max-md:block">
        <caption className="sr-only">
          Marks for {appName}, grouped by kind, with what the last check found
        </caption>
        <thead role="rowgroup" className="max-md:sr-only">
          <tr role="row" className="text-[11px] text-ash">
            <th role="columnheader" scope="col" className="border-b border-seam px-2 py-2 font-medium">
              Mark
            </th>
            <th role="columnheader" scope="col" className="border-b border-seam px-2 py-2 font-medium">
              Where it goes
            </th>
            <th role="columnheader" scope="col" className="border-b border-seam px-2 py-2 font-medium">
              Status
            </th>
          </tr>
        </thead>
        {ordered.map(([kind, list]) => (
          <tbody key={kind} role="rowgroup" data-kind={kind} className="max-md:block">
            <tr role="row" className="max-md:block">
              <th
                role="columnheader"
                aria-colspan={3}
                scope="colgroup"
                colSpan={3}
                className="border-b border-seam/60 px-2 pb-2 pt-5 text-left text-[13px] font-medium text-ivory max-md:block max-md:px-0"
              >
                {kindLabel(kind)}
                <span className="ml-2 font-mono text-[11px] text-ash">{list.length}</span>
              </th>
            </tr>
            {list.map((c) => {
              const hit = checked?.get(c.value)
              const chip = statusChip(hit?.status ?? c.status)
              const name = kind === 'record' ? recordName(c.body, c.value) : ''
              return (
                <tr
                  key={`${kind}-${c.value}`}
                  role="row"
                  className="align-top max-md:grid max-md:grid-cols-[minmax(0,1fr)_auto] max-md:gap-x-3 max-md:border-b max-md:border-seam/60 max-md:py-3"
                >
                  <th
                    role="rowheader"
                    scope="row"
                    className="border-b border-seam/60 px-2 py-2 text-left font-normal max-md:border-0 max-md:p-0"
                  >
                    <code className="font-mono text-[12px] break-all text-gold">{c.value}</code>
                    {name && <span className="mt-0.5 block text-[11px] text-ash">{name}</span>}
                  </th>
                  <td
                    role="cell"
                    className="border-b border-seam/60 px-2 py-2 text-[12px] text-ivory/90 max-md:col-span-2 max-md:row-start-2 max-md:mt-2 max-md:border-0 max-md:p-0"
                  >
                    {c.placement ? c.placement : <span className="text-ash">{c.where || '—'}</span>}
                    {hit?.where && <span className="mt-0.5 block break-all font-mono text-[11px] text-ash">{hit.where}</span>}
                  </td>
                  <td
                    role="cell"
                    className="border-b border-seam/60 px-2 py-2 max-md:col-start-2 max-md:row-start-1 max-md:border-0 max-md:p-0"
                  >
                    <Badge tone={chip.tone}>{chip.label}</Badge>
                  </td>
                </tr>
              )
            })}
          </tbody>
        ))}
      </table>
    </div>
  )
}
