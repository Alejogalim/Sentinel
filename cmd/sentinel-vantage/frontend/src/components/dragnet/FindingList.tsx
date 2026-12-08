import { useId, useMemo } from 'react'
import { AnimatePresence, motion, useReducedMotion } from 'motion/react'
import { Search } from 'lucide-react'
import type { Finding } from '../../lib/api'
import { SEVERITIES, categoryLabel, findingKey, plainTitle, shortLocation } from '../../lib/findings'
import { FindingRow, FixedRow } from './FindingRow'

export function FindingList(p: {
  findings: Finding[]                 // open, already filtered by the screen
  fixed: Finding[]                    // closed since the previous report, shown first with a check
  hasFolder: boolean
  query: string
  onQuery: (q: string) => void
  onFixWithAgent: (f: Finding) => void
  onFixAuto: (f: Finding) => void     // opens the existing FixDialog
  onCopyFix: (f: Finding) => void
  onDismiss: (f: Finding) => void
}) {
  const { findings, fixed, query, onQuery, hasFolder } = p
  const reduce = useReducedMotion()
  const fixedHeadingId = useId()
  const q = query.trim().toLowerCase()

  const openRows = useMemo(() => arrange(findings, q), [findings, q])
  const fixedRows = useMemo(() => arrange(fixed, q), [fixed, q])
  const nothingVisible = openRows.length === 0 && fixedRows.length === 0

  return (
    <div className="flex flex-col gap-4">
      {(findings.length > 6 || query !== '') && (
        <div className="relative">
          <Search
            aria-hidden
            strokeWidth={1.5}
            className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-ash-dim"
          />
          <input
            type="search"
            value={query}
            onChange={(e) => onQuery(e.target.value)}
            placeholder="Filter"
            aria-label="Filter findings"
            className="h-10 w-full rounded-md border border-seam bg-void pl-9 pr-3 text-[13px] text-ivory placeholder:text-ash-dim focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
          />
        </div>
      )}

      {fixedRows.length > 0 && (
        <section aria-labelledby={fixedHeadingId} className="overflow-hidden rounded-lg bg-panel">
          <h3
            id={fixedHeadingId}
            className="m-0 px-4 pb-1 pt-3 text-[10px] font-medium uppercase tracking-[0.08em] text-verdigris"
          >
            {fixedRows.length === 1 ? 'Fixed just now' : `${fixedRows.length} fixed just now`}
          </h3>
          <ul className="divide-y divide-seam">
            <AnimatePresence>
              {fixedRows.slice(0, 3).map((f) => (
                <motion.li
                  key={findingKey(f)}
                  initial={{ opacity: 0, y: reduce ? 0 : -4 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, transition: { duration: 0.12 } }}
                  transition={{ duration: reduce ? 0 : 0.22, ease: 'easeOut' }}
                >
                  <FixedRow finding={f} />
                </motion.li>
              ))}
            </AnimatePresence>
          </ul>
          {fixedRows.length > 3 && (
            <p className="m-0 px-4 pb-3 pt-2 text-[12px] text-ash">
              {`and ${fixedRows.length - 3} more fixed`}
            </p>
          )}
        </section>
      )}

      {openRows.length > 0 && (
        <ul aria-label="Open findings" className="divide-y divide-seam rounded-lg bg-panel">
          {openRows.map((f) => (
            <FindingRow
              key={f.id}
              finding={f}
              hasFolder={hasFolder}
              onFixWithAgent={p.onFixWithAgent}
              onFixAuto={p.onFixAuto}
              onCopyFix={p.onCopyFix}
              onDismiss={p.onDismiss}
            />
          ))}
        </ul>
      )}

      {nothingVisible &&
        (q ? (
          <p role="status" className="m-0 rounded-lg bg-panel px-6 py-8 text-center text-[13px] text-ash">
            {`No finding matches "${query.trim()}"`}
          </p>
        ) : (
          <div className="rounded-lg bg-panel px-6 py-10 text-center">
            <p className="m-0 text-[15px] text-ivory">Nothing to fix. Your app looks well hidden.</p>
            <p className="m-0 mt-1 text-[13px] text-ash">
              Scan again after you ship changes to keep it that way.
            </p>
          </div>
        ))}
    </div>
  )
}

/** Free-text match over what the row shows and says. */
function searchText(f: Finding): string {
  return [plainTitle[f.category], categoryLabel[f.category], shortLocation(f), f.evidence, f.why, f.fix]
    .join('\n')
    .toLowerCase()
}

/** Most severe first, then by place. Returns a new array; the props are never mutated. */
function arrange(list: Finding[], q: string): Finding[] {
  return list
    .filter((f) => !q || searchText(f).includes(q))
    .sort(
      (a, b) =>
        SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
        shortLocation(a).localeCompare(shortLocation(b)),
    )
}
