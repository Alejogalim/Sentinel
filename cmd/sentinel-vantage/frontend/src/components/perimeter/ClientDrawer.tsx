import { useCallback, useEffect, useRef, useState } from 'react'
import { api, type PerimeterClientDetail } from '../../lib/api'
import { copyText } from '../../lib/clipboard'
import { prefillLineup } from '../lineup/prefill'
import { Badge } from '../ui/badge'
import { Button } from '../ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '../ui/dialog'
import { STATE_DOT, STATE_LABEL, STATE_TONE } from './clientState'
import { budgetPct, clock, dateTime, num, problemOf, shortId } from './format'
import { navigateTo } from './nav'

/**
 * One client with the evidence behind it: what it fetched, what the gateway did,
 * what the canaries say it received, and the four things a person can do next.
 * Radix owns focus and Escape, so the drawer is keyboard-complete.
 */
export function ClientDrawer({
  appId,
  clientId,
  onClose,
  onChanged,
}: {
  appId: number
  clientId: string | null
  onClose: () => void
  /** Called after an action that changes what the gateway remembers. */
  onChanged: (message: string) => void
}) {
  const [detail, setDetail] = useState<PerimeterClientDetail | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState<'allow' | 'forget' | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)
  const seq = useRef(0)

  const load = useCallback(async () => {
    if (clientId === null) return
    const mine = ++seq.current
    setLoading(true)
    setError(null)
    try {
      const next = await api.perimeterClient(appId, clientId)
      if (mine !== seq.current) return
      setDetail(next)
    } catch (e) {
      if (mine !== seq.current) return
      setDetail(null)
      setError(problemOf(e))
    } finally {
      if (mine === seq.current) setLoading(false)
    }
  }, [appId, clientId])

  useEffect(() => {
    if (clientId === null) {
      seq.current++
      setDetail(null)
      setError(null)
      setActionError(null)
      setCopied(false)
      return
    }
    setDetail(null)
    setActionError(null)
    void load()
    return () => {
      seq.current++
    }
  }, [clientId, load])

  async function allow() {
    if (clientId === null || busy) return
    setBusy('allow')
    setActionError(null)
    try {
      await api.perimeterAllow(appId, clientId, 168)
      onChanged(`${detail?.uaLabel || 'Client'} allowed for 7 days.`)
      onClose()
    } catch (e) {
      setActionError(problemOf(e))
    } finally {
      setBusy(null)
    }
  }

  async function forget() {
    if (clientId === null || busy) return
    setBusy('forget')
    setActionError(null)
    try {
      await api.perimeterForget(appId, clientId)
      onChanged(`${detail?.uaLabel || 'Client'} forgotten: its records, budget and marks state were cleared.`)
      onClose()
    } catch (e) {
      setActionError(problemOf(e))
    } finally {
      setBusy(null)
    }
  }

  async function copyEvidence() {
    if (!detail) return
    const ok = await copyText(JSON.stringify(detail, null, 2))
    setCopied(ok)
    if (ok) window.setTimeout(() => setCopied(false), 2500)
  }

  // Lineup starts the case when the user says where the copy is; the session
  // and its client id travel with it, so the case keeps the link.
  function findCopy() {
    if (!clientId) return
    onClose()
    prefillLineup({
      appId,
      origin: {
        source: 'perimeter',
        sourceRef: clientId,
        title: `Session ${shortId(clientId)} — find their copy`,
      },
    })
    navigateTo('copies', 'lineup')
  }

  const records = detail?.records ?? 0
  const budget = detail?.budget ?? 0
  const why = detail?.why ?? []
  const timeline = detail?.timeline ?? []
  const marks = detail?.marks ?? []
  const topPaths = detail?.topPaths ?? []

  return (
    <Dialog open={clientId !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[min(88vh,760px)] w-[min(720px,calc(100vw-2rem))] overflow-y-auto">
        <div className="pr-8">
          <div className="text-[10px] uppercase tracking-[0.08em] text-ash-dim">Client</div>
          <DialogTitle className="mt-1 break-all font-mono text-[14px]">
            {detail?.uaLabel || (clientId ? shortId(clientId) : '—')}
          </DialogTitle>
          <DialogDescription>
            What the gateway saw from this client, and what it did about it. Every number here comes
            from Perimeter.
          </DialogDescription>
        </div>

        {loading && !detail && (
          <p role="status" className="mt-6 text-[13px] text-ash">
            Reading this client…
          </p>
        )}

        {error && (
          <div role="alert" className="mt-6 rounded-md border border-ember/40 bg-void px-4 py-3">
            <p className="text-[13px] text-ember">{error}</p>
            <button
              type="button"
              onClick={() => void load()}
              className="mt-2 text-[12px] text-gold underline decoration-gold/50 underline-offset-2 hover:decoration-gold"
            >
              Try again
            </button>
          </div>
        )}

        {detail && (
          <div className="mt-5 space-y-5">
            <div className="flex flex-wrap items-center gap-3">
              <span aria-hidden className={`size-2 rounded-full ${STATE_DOT[detail.state]}`} />
              <Badge tone={STATE_TONE[detail.state]}>{STATE_LABEL[detail.state]}</Badge>
              <span className="font-mono text-[11px] text-ash">{detail.id}</span>
              <span className="text-[11px] text-ash-dim">
                {detail.policy === 'api' ? 'API policy' : 'Browser policy'}
              </span>
              {detail.allowedUntil && (
                <span className="text-[11px] text-verdigris">
                  allowed until {dateTime(detail.allowedUntil)}
                </span>
              )}
            </div>

            <div>
              <div className="flex items-end justify-between gap-4">
                <div className="text-[10px] uppercase tracking-[0.08em] text-ash-dim">
                  Records against the budget
                </div>
                <div className="font-mono text-[13px] tabular-nums text-ivory">
                  {num(records)} <span className="text-ash-dim">/ {budget > 0 ? num(budget) : '—'}</span>
                </div>
              </div>
              <span aria-hidden className="mt-2 block h-1.5 overflow-hidden bg-seam/70">
                <span
                  className={detail.state === 'stopped' ? 'block h-full bg-ember' : 'block h-full bg-gold'}
                  style={{ width: `${budgetPct(records, budget)}%` }}
                />
              </span>
              <dl className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-4">
                {[
                  ['Requests', num(detail.requests)],
                  ['Sessions', num(detail.sessions)],
                  ['Marks served', num(detail.marksServed)],
                  ['Attacks', num(detail.attacks)],
                ].map(([label, value]) => (
                  <div key={label} className="min-w-0">
                    <dt className="text-[10px] uppercase tracking-[0.08em] text-ash-dim">{label}</dt>
                    <dd className="mt-0.5 font-mono text-[12px] tabular-nums text-ivory">{value}</dd>
                  </div>
                ))}
              </dl>
            </div>

            <div>
              <div className="text-[10px] uppercase tracking-[0.08em] text-ash-dim">Why</div>
              {why.length === 0 ? (
                <p className="mt-1 text-[12px] text-ash">Nothing flagged this client.</p>
              ) : (
                <ul className="mt-1 list-disc space-y-0.5 pl-5 text-[12px] text-ivory">
                  {why.map((reason) => (
                    <li key={reason}>{reason}</li>
                  ))}
                </ul>
              )}
              {topPaths.length > 0 && (
                <ul aria-label="Most requested paths" className="mt-2 space-y-1">
                  {topPaths.map((p) => (
                    <li key={p.path} className="flex items-baseline justify-between gap-3 text-[11px]">
                      <span className="min-w-0 break-all font-mono text-ash">{p.path}</span>
                      <span className="shrink-0 font-mono tabular-nums text-ash-dim">{num(p.count)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div>
              <div className="text-[10px] uppercase tracking-[0.08em] text-ash-dim">
                Marks this client received
              </div>
              {marks.length === 0 ? (
                <p className="mt-1 text-[12px] text-ash">No marked record was served to this client.</p>
              ) : (
                <table className="mt-1 w-full text-left text-[11px]">
                  <thead className="text-ash-dim">
                    <tr>
                      <th className="py-1 pr-2 font-normal uppercase tracking-wide">When</th>
                      <th className="py-1 pr-2 font-normal uppercase tracking-wide">Path</th>
                      <th className="py-1 pr-2 font-normal uppercase tracking-wide">Canary</th>
                      <th className="py-1 font-normal uppercase tracking-wide">Served</th>
                    </tr>
                  </thead>
                  <tbody>
                    {marks.map((m, i) => (
                      <tr key={`${m.ts}-${m.canary}-${i}`} className="border-t border-seam/40 align-top">
                        <td className="py-1 pr-2 font-mono text-ash">{clock(m.ts)}</td>
                        <td className="max-w-[14rem] break-all py-1 pr-2 font-mono text-ash">{m.path || '—'}</td>
                        <td className="max-w-[12rem] break-all py-1 pr-2 font-mono text-ivory">{m.canary}</td>
                        <td className={m.served ? 'py-1 font-mono text-ivory' : 'py-1 text-ash'}>
                          {m.served || '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            <div>
              <div className="text-[10px] uppercase tracking-[0.08em] text-ash-dim">
                Timeline · newest first
              </div>
              {timeline.length === 0 ? (
                <p className="mt-1 text-[12px] text-ash">No recorded steps yet.</p>
              ) : (
                <ol className="scroll-thin mt-1 max-h-64 space-y-1 overflow-y-auto pr-2">
                  {timeline.map((e, i) => (
                    <li
                      key={`${e.ts}-${e.kind}-${i}`}
                      className="grid grid-cols-[64px_92px_minmax(0,1fr)] items-baseline gap-2 text-[11px]"
                    >
                      <time className="font-mono tabular-nums text-ash-dim" dateTime={e.ts}>
                        {clock(e.ts)}
                      </time>
                      <span
                        className={
                          e.kind === 'attack' || e.kind === 'stopped' ? 'text-ember' : 'text-gold'
                        }
                      >
                        {e.kind}
                      </span>
                      <span className="min-w-0 truncate text-ash">
                        {e.path && <span className="mr-1 font-mono">{e.path}</span>}
                        {e.reason || '—'}
                      </span>
                    </li>
                  ))}
                </ol>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2 border-t border-seam/60 pt-4">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                loading={busy === 'allow'}
                disabled={busy !== null || detail.state === 'allowed'}
                onClick={() => void allow()}
              >
                Allow 7 days
              </Button>
              <Button
                type="button"
                variant="danger"
                size="sm"
                loading={busy === 'forget'}
                disabled={busy !== null}
                onClick={() => void forget()}
              >
                Forget
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={busy !== null}
                onClick={() => void copyEvidence()}
              >
                {copied ? 'Copied' : 'Copy evidence JSON'}
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={busy !== null || !clientId}
                onClick={findCopy}
              >
                Find their copy
              </Button>
            </div>
            <p className="text-[11px] leading-snug text-ash-dim">
              Allow skips budgets and the ladder for seven days. Forget clears reputation, record
              counters and marks state for this client.
            </p>
            {actionError && (
              <p role="alert" className="rounded-md border border-ember/40 bg-void px-3 py-2 text-[12px] text-ember">
                {actionError}
              </p>
            )}
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}
