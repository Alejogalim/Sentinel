import type { ReactNode } from 'react'
import { cn } from '../../lib/utils'

export type GroupedRow = {
  key: string
  /** First column: the thing itself (a value, a name). Rendered as the row header. */
  primary: ReactNode
  /** Middle column: where / what / why, in plain words. */
  detail?: ReactNode
  /** Last column: a status chip and/or the row's actions. */
  status?: ReactNode
}

export type RowGroup = { key: string; label: ReactNode; rows: GroupedRow[] }

/**
 * The Tripwire marks table, generalised: three columns (thing · detail ·
 * status), rows grouped under a labelled header with a count, hairline rules,
 * transparent so the starfield shows. On a phone each row stacks: the thing,
 * its detail, then its status and actions. Every Fortify, Live and Copies list
 * uses this instead of its own table or card list.
 */
export function GroupedTable({
  caption,
  columns,
  groups,
  className,
}: {
  /** Screen-reader caption: what the table lists. */
  caption: string
  /** Header labels for the three columns. */
  columns: [string, string, string]
  groups: RowGroup[]
  className?: string
}) {
  const single = groups.length === 1
  return (
    <div className={cn('scroll-thin overflow-x-auto', className)}>
      <table role="table" className="w-full border-collapse text-left text-sm max-md:block">
        <caption className="sr-only">{caption}</caption>
        <thead role="rowgroup" className="max-md:sr-only">
          <tr role="row" className="text-[11px] text-ash">
            {columns.map((c, i) => (
              <th
                key={c}
                role="columnheader"
                scope="col"
                className={cn('border-b border-seam px-2 py-2 font-medium', i === 2 && 'text-right')}
              >
                {c}
              </th>
            ))}
          </tr>
        </thead>
        {groups.map((g) => (
          <tbody key={g.key} role="rowgroup" className="max-md:block">
            {!single && (
              <tr role="row" className="max-md:block">
                <th
                  role="columnheader"
                  aria-colspan={3}
                  scope="colgroup"
                  colSpan={3}
                  className="border-b border-seam/60 px-2 pb-2 pt-5 text-left text-[13px] font-medium text-ivory max-md:block max-md:px-0"
                >
                  {g.label}
                  <span className="ml-2 font-mono text-[11px] text-ash">{g.rows.length}</span>
                </th>
              </tr>
            )}
            {g.rows.map((r) => (
              <tr
                key={r.key}
                role="row"
                className="align-top max-md:grid max-md:grid-cols-1 max-md:gap-y-2 max-md:border-b max-md:border-seam/60 max-md:py-3"
              >
                <th
                  role="rowheader"
                  scope="row"
                  className="border-b border-seam/60 px-2 py-2.5 text-left font-normal max-md:border-0 max-md:p-0"
                >
                  {r.primary}
                </th>
                <td
                  role="cell"
                  className="border-b border-seam/60 px-2 py-2.5 text-[12px] text-ivory/90 max-md:border-0 max-md:p-0"
                >
                  {r.detail ?? <span className="text-ash">—</span>}
                </td>
                <td
                  role="cell"
                  className="border-b border-seam/60 px-2 py-2.5 md:text-right max-md:border-0 max-md:p-0"
                >
                  <div className="flex flex-wrap items-start gap-2 md:justify-end">{r.status}</div>
                </td>
              </tr>
            ))}
          </tbody>
        ))}
      </table>
    </div>
  )
}

/** The primary cell's two lines: a mono gold value (or ivory name) and a muted sub-line. */
export function RowPrimary({ value, sub, mono = true }: { value: ReactNode; sub?: ReactNode; mono?: boolean }) {
  return (
    <>
      {mono ? (
        <code className="font-mono text-[12px] break-all text-gold">{value}</code>
      ) : (
        <span className="text-[13px] text-ivory">{value}</span>
      )}
      {sub && <span className="mt-0.5 block text-[11px] text-ash">{sub}</span>}
    </>
  )
}
