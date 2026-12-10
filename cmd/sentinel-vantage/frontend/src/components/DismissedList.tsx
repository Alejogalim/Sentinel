import { useCallback, useEffect, useRef, useState } from 'react'
import { ChevronDown } from 'lucide-react'
import { api, type DismissKind, type DismissedFinding } from '../lib/api'
import { categoryLabel } from '../lib/findings'
import { Button } from './ui/button'
import { Badge } from './ui/badge'
import { Collapse } from './ui/collapse'
import { calloutClass } from './screen/Callout'
import { cn } from '../lib/utils'

function problemOf(e: unknown): string {
  const err = e as { status?: number; message?: string } | null
  const message = err?.message?.trim()
  if (err?.status === 404 && (!message || /^(404 )?(page )?not found$/i.test(message))) {
    return 'This core build has no dismiss route yet. Restart Sentinel (make stop, then make dev).'
  }
  if (message) return message
  return 'The core did not answer.'
}

function locationOf(d: DismissedFinding): string {
  const where = d.url || d.file || ''
  return d.line ? `${where}:${d.line}` : where
}

function dateOf(created: string): string {
  const when = new Date(created)
  if (Number.isNaN(when.getTime())) return created
  return when.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })
}

/** The chip for a dismissal's kind. Accepted risks show when they expire. */
function kindChip(d: DismissedFinding): { label: string; tone: 'gold' | 'ash' } {
  if (d.kind === 'structural') return { label: 'Structural', tone: 'ash' }
  if (d.kind === 'accepted_risk') {
    return { label: d.expires ? `Accepted until ${dateOf(d.expires)}` : 'Accepted', tone: 'gold' }
  }
  return { label: 'Not a problem', tone: 'ash' }
}

/** Dismissed findings for one app, collapsed by default. Restoring one brings it
    back on the next scan; the stored report is not touched until then. */
export function DismissedList({
  appId,
  refreshKey,
  onCount,
}: {
  appId: number
  refreshKey: number
  onCount?: (count: number) => void
}) {
  const [items, setItems] = useState<DismissedFinding[] | null>(null)
  const [loadError, setLoadError] = useState<unknown>(null)
  const [open, setOpen] = useState(false)
  const [restoring, setRestoring] = useState<string | null>(null)
  const [restoreError, setRestoreError] = useState<unknown>(null)
  const [restoredCount, setRestoredCount] = useState(0)
  const noteRef = useRef<HTMLParagraphElement>(null)
  // Drops responses that arrive after a newer load started (or after unmount).
  const seq = useRef(0)

  const load = useCallback(() => {
    const mine = ++seq.current
    api.dragnetDismissed(appId).then(
      (list) => {
        if (mine !== seq.current) return
        setItems(list)
        setLoadError(null)
      },
      (e: unknown) => {
        if (mine === seq.current) setLoadError(e)
      },
    )
  }, [appId])

  // The count drives the disclosure, so it loads even while closed.
  useEffect(() => {
    load()
    return () => {
      seq.current++
    }
  }, [load, refreshKey])

  // Opening reloads so the panel shows the current list.
  useEffect(() => {
    if (open) load()
  }, [open, load])

  // Reports the count as soon as it loads, so the parent can notice agent dismissals.
  useEffect(() => {
    if (items !== null) onCount?.(items.length)
  }, [items, onCount])

  // Restoring removes the row that held focus; move focus to the confirmation note.
  useEffect(() => {
    if (restoredCount > 0) noteRef.current?.focus()
  }, [restoredCount])

  async function restore(fingerprint: string) {
    if (restoring) return
    setRestoring(fingerprint)
    setRestoreError(null)
    try {
      await api.dragnetRestore(appId, fingerprint)
      setRestoredCount((n) => n + 1)
      load()
    } catch (e) {
      setRestoreError(e)
    } finally {
      setRestoring(null)
    }
  }

  const count = items?.length ?? 0
  const agentCount = items?.filter((d) => d.source === 'agent').length ?? 0
  // Hidden at zero; kept while the restore note is up so the confirmation has somewhere to stay.
  if (count === 0 && restoredCount === 0) return null

  return (
    <div className="flex flex-col">
      <button
        id="dismissed-toggle"
        type="button"
        aria-expanded={open}
        aria-controls="dismissed-panel"
        onClick={() => setOpen((v) => !v)}
        className="flex min-h-10 w-full items-center justify-between gap-3 py-2 text-left text-[13px] text-ash transition-colors hover:text-ivory focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-gold"
      >
        <span>
          Dismissed <span className="tabular-nums">({agentCount > 0 ? `${count}, ${agentCount} by agent` : count})</span>
        </span>
        <ChevronDown aria-hidden strokeWidth={1.5} className={cn('size-4 shrink-0 transition-transform', open && 'rotate-180')} />
      </button>

      <Collapse open={open} id="dismissed-panel">
        <div className="pt-3">
          {restoredCount > 0 && (
            <p
              ref={noteRef}
              tabIndex={-1}
              role="status"
              className={cn(calloutClass('verdigris'), 'mb-4 outline-none')}
            >
              Restored. Scan again to see it.
            </p>
          )}

          {loadError !== null && (
            <p role="alert" className="mb-4 text-[13px] text-ember">
              {problemOf(loadError)}
            </p>
          )}

          {restoreError !== null && (
            <p role="alert" className="mb-4 text-[13px] text-ember">
              {problemOf(restoreError)}
            </p>
          )}

          {items === null ? (
            <p role="status" className="text-[13px] text-ash">
              Loading…
            </p>
          ) : (
            <ul className="divide-y divide-seam/60">
              {items.map((d) => {
                const where = locationOf(d)
                const agent = d.source === 'agent'
                const chip = kindChip(d)
                return (
                  <li key={d.fingerprint} className="flex flex-col gap-2 py-4 first:pt-0 last:pb-0">
                    <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
                      <span className="flex min-w-0 flex-wrap items-center gap-2 text-[13px] text-ivory">
                        {categoryLabel[d.category] ?? d.category}
                        <Badge tone={chip.tone} className="px-1.5 py-0.5 text-[10px]">
                          {chip.label}
                        </Badge>
                        {agent && (
                          <Badge tone="gold" className="px-1.5 py-0.5 text-[10px]" title="Your coding agent marked this as not an issue">
                            Agent
                          </Badge>
                        )}
                      </span>
                      <span className="text-[11px] text-ash">{dateOf(d.created)}</span>
                    </div>
                    {where !== '' && (
                      <p className="break-all font-mono text-[11px] text-ash">{where}</p>
                    )}
                    <p
                      title={d.evidence}
                      className="max-h-20 overflow-hidden break-all py-1 font-mono text-[11px] text-ivory/90"
                    >
                      {d.evidence}
                    </p>
                    {agent ? (
                      <p className="text-[12px] text-ash">
                        Marked as not an issue by your coding agent: {d.reason || 'no reason given'}
                      </p>
                    ) : (
                      d.reason && <p className="text-[12px] text-ash">Reason: {d.reason}</p>
                    )}
                    <div>
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        loading={restoring === d.fingerprint}
                        disabled={restoring !== null && restoring !== d.fingerprint}
                        onClick={() => void restore(d.fingerprint)}
                      >
                        Restore
                        <span className="sr-only"> {where || categoryLabel[d.category]}</span>
                      </Button>
                    </div>
                  </li>
                )
              })}
            </ul>
          )}
        </div>
      </Collapse>
    </div>
  )
}
