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
    <div className="scroll-thin -mx-1 overflow-x-auto px-1">
      <table className="w-full border-collapse text-left text-sm">
        <caption className="sr-only">
          Marks for {appName}, grouped by kind, with what the last check found
        </caption>
        <thead>
          <tr className="text-[10px] uppercase tracking-widest text-ash">
            <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">
              Mark
            </th>
            <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">
              Where it goes
            </th>
            <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">
              Status
            </th>
          </tr>
        </thead>
        {ordered.map(([kind, list]) => (
          <tbody key={kind} data-kind={kind}>
            <tr>
              <th
                scope="colgroup"
                colSpan={3}
                className="border-b border-seam/60 bg-raised/40 px-2 py-1.5 text-left text-[11px] font-medium text-ivory"
              >
                {kindLabel(kind)}
                <span className="ml-2 font-mono text-[10px] text-ash">
                  {list.length}
                </span>
              </th>
            </tr>
            {list.map((c) => {
              const hit = checked?.get(c.value)
              const chip = statusChip(hit?.status ?? c.status)
              const name = kind === 'record' ? recordName(c.body, c.value) : ''
              return (
                <tr key={`${kind}-${c.value}`} className="align-top">
                  <th scope="row" className="border-b border-seam/60 px-2 py-2 text-left font-normal">
                    <code className="font-mono text-[12px] break-all text-gold">{c.value}</code>
                    {name && (
                      <span className="mt-0.5 block text-[11px] text-ash">{name}</span>
                    )}
                  </th>
                  <td className="border-b border-seam/60 px-2 py-2 text-[12px] text-ivory/90">
                    {c.placement ? c.placement : <span className="text-ash">{c.where || '—'}</span>}
                    {hit?.where && (
                      <span className="mt-0.5 block font-mono text-[11px] text-ash">{hit.where}</span>
                    )}
                  </td>
                  <td className="border-b border-seam/60 px-2 py-2">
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
