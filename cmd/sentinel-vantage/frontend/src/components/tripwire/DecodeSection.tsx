import { useId, useState } from 'react'
import { ChevronDown } from 'lucide-react'
import { api, CoreError, type Decoded, type TripwireHit, type TripwireSession } from '../../lib/api'
import { cn } from '../../lib/utils'
import { Button } from '../ui/button'
import { Collapse } from '../ui/collapse'
import { Callout } from '../screen/Callout'
import { enter, panelClass } from '../screen/Panel'
import { kindLabel } from './kinds'

type Problem = { message: string; hint: string }

/**
 * The core answers {"error": "..."}, which lib/api turns into a CoreError. Every
 * failure keeps the same promise: nothing on disk changed, and the reason is the
 * core's own words when it gave any.
 */
function readProblem(e: unknown): Problem {
  if (e instanceof CoreError) {
    const said = e.message.trim()
    if (e.status === 404 || e.status === 501) {
      return {
        message: 'This core build has no decode route yet.',
        hint: 'Decoding starts working once the Go side ships it. Nothing was written to your app.',
      }
    }
    return {
      message: said || `The core answered ${e.status}.`,
      hint: 'Nothing was written. Try again; if it keeps failing, the core log on :7710 has the reason.',
    }
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return {
    message: said || 'The core did not answer.',
    hint: 'Tripwire runs on the local core at :7710. Start it with make dev and try again.',
  }
}

/** Lists the core did not send read as empty, never as an invented hit. */
function normaliseDecoded(input: Decoded): Decoded {
  const raw = (input && typeof input === 'object' ? input : {}) as Partial<Decoded>
  const sessionsOf = (v: unknown): TripwireSession[] =>
    Array.isArray(v)
      ? v
          .filter((s): s is TripwireSession => Boolean(s) && typeof s === 'object')
          .map((s) => ({
            session: typeof s.session === 'string' ? s.session : '',
            evidence: Array.isArray(s.evidence)
              ? s.evidence.filter((e): e is string => typeof e === 'string')
              : [],
          }))
      : []
  return {
    hits: Array.isArray(raw.hits)
      ? raw.hits.filter((h): h is TripwireHit => Boolean(h) && typeof h === 'object')
      : [],
    sessions: sessionsOf(raw.sessions),
    candidates: sessionsOf(raw.candidates),
    skipped: Array.isArray(raw.skipped)
      ? raw.skipped.filter((s): s is string => typeof s === 'string')
      : [],
  }
}

/** One decoded session list; matched and candidate lists differ only in wording. */
function SessionList({
  title,
  empty,
  sessions,
}: {
  title: string
  empty: string
  sessions: TripwireSession[]
}) {
  return (
    <div>
      <h4 className="mb-2 text-[12px] font-medium text-ivory">{title}</h4>
      {sessions.length === 0 ? (
        <p className="text-sm text-ash">{empty}</p>
      ) : (
        <ul className="divide-y divide-seam/60 border-y border-seam/60">
          {sessions.map((s) => (
            <li key={s.session} className="py-2.5">
              <code className="font-mono text-[12px] text-gold">{s.session}</code>
              {s.evidence && s.evidence.length > 0 && (
                <ul className="mt-1 space-y-0.5">
                  {s.evidence.map((e, i) => (
                    <li key={`${s.session}-${i}`} className="text-[11px] text-ash">
                      {e}
                    </li>
                  ))}
                </ul>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

/**
 * "Check a suspected copy": paste what a clone hands out and read the marks back.
 * Collapsed by default — the three steps above are the flow; this is the check
 * you run once you already have a suspect.
 */
export function DecodeSection({
  onAnnounce,
  onDecoded,
  className,
}: {
  /** One sentence for the screen's live region, so the result is not visual only. */
  onAnnounce: (text: string) => void
  /** How many marks the pasted copy carried; null when nothing is decoded. Feeds the summary strip. */
  onDecoded?: (marksFound: number | null) => void
  className?: string
}) {
  const id = useId()
  const [open, setOpen] = useState(false)
  const [text, setText] = useState('')
  const [decoding, setDecoding] = useState(false)
  const [decoded, setDecoded] = useState<Decoded | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)

  async function decode() {
    if (decoding || text.trim() === '') return
    setDecoding(true)
    setProblem(null)
    try {
      const next = normaliseDecoded(await api.tripwireDecode(text))
      setDecoded(next)
      onDecoded?.(next.hits.length)
      onAnnounce(
        `${next.hits.length} ${next.hits.length === 1 ? 'mark' : 'marks'} found, ${
          next.sessions.length
        } ${next.sessions.length === 1 ? 'session' : 'sessions'} matched.`,
      )
    } catch (e) {
      setDecoded(null)
      onDecoded?.(null)
      setProblem(readProblem(e))
      onAnnounce('Decode failed. Nothing was written.')
    } finally {
      setDecoding(false)
    }
  }

  return (
    <section
      aria-label="Check a suspected copy"
      className={cn(panelClass, enter(3).className, 'py-3 sm:py-4 lg:py-4', className)}
      style={enter(3).style}
    >
      <button
        type="button"
        aria-expanded={open}
        aria-controls={`${id}-panel`}
        onClick={() => setOpen((o) => !o)}
        className="flex min-h-10 w-full items-center justify-between gap-3 text-left focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
      >
        <span>
          <span className="block text-[15px] font-semibold text-ivory">
            Check a suspected copy
          </span>
          <span className="mt-1 block text-[13px] leading-[1.55] text-ash">
            Paste what a copy hands out — a page body, a JSON response or a HAR — and Tripwire names
            the session that took it.
          </span>
        </span>
        <ChevronDown
          aria-hidden
          strokeWidth={1.5}
          className={cn('size-4 shrink-0 text-ash transition-transform', open && 'rotate-180')}
        />
      </button>

      <Collapse open={open} id={`${id}-panel`}>
        <div className="mt-4 border-t border-seam/60 pt-4">
          <label htmlFor={`${id}-text`} className="text-[12px] font-medium text-ash">
            Captured response
          </label>
          <textarea
            id={`${id}-text`}
            value={text}
            onChange={(e) => setText(e.target.value)}
            spellCheck={false}
            rows={6}
            placeholder="Paste a page body, a JSON response, or a HAR file…"
            className="scroll-thin mt-2 w-full resize-y border border-seam bg-transparent px-3 py-2 font-mono text-[11px] leading-relaxed text-ivory placeholder:text-ash-dim"
          />

          <div className="mt-3 flex flex-wrap items-center gap-3">
            <Button
              type="button"
              variant="primary"
              size="sm"
              onClick={() => void decode()}
              disabled={decoding || text.trim() === ''}
            >
              {decoding ? 'Decoding…' : 'Decode'}
            </Button>
            {(text !== '' || decoded || problem) && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => {
                  setText('')
                  setDecoded(null)
                  onDecoded?.(null)
                  setProblem(null)
                }}
              >
                Clear
              </Button>
            )}
          </div>

          {problem && (
            <Callout tone="ember" role="alert" className="mt-3">
              <p>{problem.message}</p>
              <p className="mt-1 text-[12px] text-ash">{problem.hint}</p>
            </Callout>
          )}

          {decoded && (
            <div className="mt-4 space-y-4">
              <div>
                <h4 className="mb-2 text-[12px] font-medium text-ivory">
                  Marks found · {decoded.hits.length}
                </h4>
                {decoded.hits.length === 0 ? (
                  <p className="text-sm text-ash">No stored mark appears here.</p>
                ) : (
                  <div className="scroll-thin -mx-1 overflow-x-auto px-1">
                    <table className="w-full border-collapse text-left text-sm">
                      <thead>
                        <tr className="text-[11px] font-medium text-ash">
                          <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">
                            Mark
                          </th>
                          <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">
                            Kind
                          </th>
                          <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">
                            Session mark
                          </th>
                          <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">
                            Where
                          </th>
                        </tr>
                      </thead>
                      <tbody>
                        {decoded.hits.map((h, i) => (
                          <tr key={`${h.canary}-${h.where}-${i}`} className="align-top">
                            <th scope="row" className="border-b border-seam/60 px-2 py-2 text-left">
                              <code className="font-mono text-[12px] text-gold">{h.canary}</code>
                            </th>
                            <td className="border-b border-seam/60 px-2 py-2 text-xs text-ash">
                              {kindLabel(h.kind)}
                            </td>
                            <td className="border-b border-seam/60 px-2 py-2 font-mono text-[11px] text-ivory">
                              {h.mark || '—'}
                            </td>
                            <td className="border-b border-seam/60 px-2 py-2 font-mono text-[11px] text-ivory/90">
                              {h.where || 'input'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              <SessionList
                title={`Matched sessions · ${decoded.sessions.length}`}
                empty="No session in the ledger matches. A human session leaves no mark behind."
                sessions={decoded.sessions}
              />

              {(decoded.candidates?.length ?? 0) > 0 && (
                <SessionList
                  title={`Candidate sessions · ${decoded.candidates?.length ?? 0}`}
                  empty=""
                  sessions={decoded.candidates ?? []}
                />
              )}

              {(decoded.skipped?.length ?? 0) > 0 && (
                <div className="border-t border-seam/60 pt-3">
                  <p className="text-sm text-ivory">Some files were too large to decode.</p>
                  <ul className="mt-1 space-y-0.5">
                    {decoded.skipped?.map((s) => (
                      <li key={s} className="font-mono text-[11px] text-ash">
                        {s}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>
      </Collapse>
    </section>
  )
}
