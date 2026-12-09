import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  api,
  type LineupCase,
  type LineupCaseSource,
  type LineupMarksPreview,
  type LineupReport,
  type LineupSuspect,
} from '../../lib/api'
import type { AppView } from '../../lib/useApps'
import { providerLabel } from '../../lib/useAIStatus'
import { hasNativePicker, pickFolder } from '../../lib/pickFolder'
import { Button } from '../ui/button'
import { StrengthBadge } from './StrengthBadge'
import { navigateTo } from '../perimeter/nav'
import { STATUS_LABELS, providerName, readProblem, readSuspect, suspectLabel, type LineupProblem } from './format'

/** Whether the form's re-read target is the case's own target. */
function sameTarget(a: LineupSuspect, b: LineupSuspect): boolean {
  if (a.repo || b.repo) return !!a.repo && a.repo === b.repo
  if (a.url || b.url) return !!a.url && a.url === b.url
  return !!a.root && a.root === b.root
}

/**
 * The one Compare form: a suspect that may be an address, a GitHub repo or a
 * folder, what will be searched, and the judge consent. It creates the case
 * first, so the run always files under a case the screen can open.
 */
export function CompareForm({
  app,
  caseId,
  initialSuspect,
  defaultAi = false,
  origin,
  onRan,
}: {
  app: AppView
  /** Compare again from inside a case: file the run under that case. */
  caseId?: number
  initialSuspect?: LineupSuspect
  /** Open with the judge already ticked (a "Next" from the verdict asks for it). */
  defaultAi?: boolean
  /** Where this case came from, carried when the form creates it. */
  origin?: { source: LineupCaseSource; sourceRef?: string; title?: string }
  onRan: (report: LineupReport, caseId: number | null) => void
}) {
  const [raw, setRaw] = useState(
    () => initialSuspect?.repo ?? initialSuspect?.url ?? initialSuspect?.root ?? '',
  )
  const [aiOn, setAiOn] = useState(false)
  const [marks, setMarks] = useState<LineupMarksPreview | null>(null)
  const [marksProblem, setMarksProblem] = useState<LineupProblem | null>(null)
  const [running, setRunning] = useState(false)
  const [elapsed, setElapsed] = useState(0)
  const [problem, setProblem] = useState<LineupProblem | null>(null)
  const aiStatus = useAiStatusLite()
  const marksSeq = useRef(0)

  const loadMarks = useCallback(async () => {
    const mine = ++marksSeq.current
    try {
      const next = await api.lineupMarks(app.id)
      if (mine !== marksSeq.current) return
      setMarks(next)
      setMarksProblem(null)
    } catch (e) {
      if (mine !== marksSeq.current) return
      setMarks(null)
      setMarksProblem(readProblem(e))
    }
  }, [app.id])

  useEffect(() => {
    void loadMarks()
  }, [loadMarks])

  // A caller can ask for the judge (a "Next" from the verdict). The box is
  // ticked only when a provider is actually ready: a ticked, disabled checkbox
  // would run into a 409 and could not be unticked.
  useEffect(() => {
    setAiOn(defaultAi && !aiStatus.blocked)
  }, [defaultAi, aiStatus.blocked])

  // A real elapsed clock; the run is one long request, so the screen never
  // claims a stage it has not seen.
  useEffect(() => {
    if (!running) return
    const started = Date.now()
    setElapsed(0)
    const id = window.setInterval(() => setElapsed(Math.round((Date.now() - started) / 1000)), 1000)
    return () => window.clearInterval(id)
  }, [running])

  async function browse() {
    const dir = await pickFolder()
    if (dir) setRaw(dir)
  }

  async function compare() {
    if (running) return
    const read = readSuspect(raw)
    if (!read.ok) {
      setProblem({ message: read.error })
      return
    }
    // The field holds only where the copy is; comparing that same target again
    // keeps the case's commit and path, so the report and the notice carry them.
    const suspect: LineupSuspect =
      initialSuspect && sameTarget(initialSuspect, read.suspect) && (initialSuspect.commit || initialSuspect.path)
        ? { ...read.suspect, commit: initialSuspect.commit, path: initialSuspect.path }
        : read.suspect
    setProblem(null)
    setRunning(true)
    let runCase = caseId ?? null
    try {
      if (runCase === null) {
        try {
          const created = await api.createLineupCase({
            appId: app.id,
            suspect,
            source: origin?.source ?? 'manual',
            sourceRef: origin?.sourceRef,
            title: origin?.title,
          })
          runCase = created.id
        } catch {
          // Filing the case is a convenience; the run still creates one.
        }
      }
      const report = await api.lineupRun({
        appId: app.id,
        caseId: runCase ?? undefined,
        suspect,
        ai: aiOn,
        consent: aiOn,
      })
      onRan(report, runCase)
    } catch (e) {
      setProblem(readProblem(e))
    } finally {
      setRunning(false)
    }
  }

  const read = raw.trim() ? readSuspect(raw) : null
  const strong = marks?.strong ?? 0
  const appNames = (marks?.apps ?? []).map((a) => a.name)

  return (
    <section aria-labelledby="lineup-compare" className="border border-seam p-5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="lineup-compare" className="text-[13px] font-semibold tracking-wide text-ivory">
          Compare a suspect
        </h2>
        <span className="text-[11px] text-ash">It stays on this machine; nothing is uploaded.</span>
      </div>

      <div className="mt-3">
        <label htmlFor="lineup-suspect" className="text-[11px] uppercase tracking-widest text-ash">
          Where is their copy?
        </label>
        <div className="mt-1.5 flex flex-wrap items-stretch gap-2">
          <input
            id="lineup-suspect"
            value={raw}
            onChange={(e) => setRaw(e.target.value)}
            spellCheck={false}
            autoComplete="off"
            disabled={running}
            placeholder="https://their-copy.com, https://github.com/owner/repo, or /path/to/folder"
            aria-describedby="lineup-suspect-read"
            className="h-10 min-w-0 flex-1 border border-seam bg-transparent px-3 font-mono text-[12px] text-ivory placeholder:font-sans placeholder:text-[12px] placeholder:text-ash focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
          />
          <Button
            type="button"
            variant="secondary"
            size="sm"
            className="h-10"
            disabled={running || !hasNativePicker()}
            title={hasNativePicker() ? undefined : 'Browse is available in the desktop window; type the path here.'}
            onClick={() => void browse()}
          >
            Browse…
          </Button>
          <Button
            type="button"
            variant="primary"
            size="sm"
            className="h-10"
            loading={running}
            disabled={running}
            onClick={() => void compare()}
          >
            Compare
          </Button>
        </div>
        <p
          id="lineup-suspect-read"
          className={
            read && !read.ok ? 'mt-1.5 text-[11px] text-gold' : 'mt-1.5 text-[11px] leading-snug text-ash'
          }
        >
          {read
            ? read.ok
              ? read.understood
              : read.error
            : 'An address is captured and compared screen by screen. A GitHub repo or a folder is read for marks without a capture.'}
        </p>
      </div>

      <div className="mt-3 border-t border-seam/60 pt-3">
        {marksProblem ? (
          <p role="alert" className="text-[12px] text-ember">
            {marksProblem.message}
          </p>
        ) : marks === null ? (
          <p className="text-[11px] text-ash">Reading your marks…</p>
        ) : marks.marks === 0 ? (
          <p className="text-[12px] text-ash">
            No marks to search yet. Add record marks in Tripwire so a copy carries something only
            you served: {''}
            <button
              type="button"
              className="underline decoration-seam underline-offset-2 hover:text-ivory"
              onClick={() => navigateTo('fortify', 'tripwire')}
            >
              open Tripwire
            </button>
          </p>
        ) : (
          <p className="text-[12px] text-ash">
            Looking for {marks.marks} {marks.marks === 1 ? 'mark' : 'marks'}
            {appNames.length > 0 ? ` from ${appNames.slice(0, 3).join(', ')}` : ''} ({strong}{' '}
            strong).{' '}
            {strong === 0 && (
              <button
                type="button"
                className="underline decoration-seam underline-offset-2 hover:text-ivory"
                onClick={() => navigateTo('fortify', 'tripwire')}
              >
                Add record marks in Tripwire
              </button>
            )}
          </p>
        )}
      </div>

      <div className="mt-3">
        <label className="flex cursor-pointer items-start gap-2.5 text-[12px] text-ivory">
          <input
            type="checkbox"
            checked={aiOn}
            disabled={running || aiStatus.blocked}
            onChange={(e) => setAiOn(e.target.checked)}
            className="mt-0.5 size-4 shrink-0 cursor-pointer accent-gold"
            aria-describedby="lineup-ai-note"
          />
          <span>Also ask the AI judge</span>
        </label>
        <p id="lineup-ai-note" className="mt-1 pl-6 text-[11px] leading-snug text-ash">
          {aiStatus.note} When it is on, one screenshot per screen and that page’s text go to the
          judge; nothing else leaves this machine.
        </p>
      </div>

      {running && (
        <div
          role="status"
          aria-live="polite"
          className="mt-4 border-l-2 border-gold/60 bg-basalt/60 px-3 py-2"
        >
          <div className="flex items-center justify-between gap-3 text-[12px] text-ivory">
            <span>Comparing</span>
            <span className="font-mono tabular-nums text-ash">{elapsed} s</span>
          </div>
          <p className="mt-1 text-[11px] leading-snug text-ash">
            Capture both apps → read your marks and Perimeter sessions → compare the screens
            {aiOn ? ' → ask the judge' : ''}. This can take a minute; the screen updates when it
            finishes.
          </p>
        </div>
      )}

      {problem && (
        <div role="alert" className="mt-4 border border-ember/40 px-3 py-2">
          <p className="text-[12px] text-ember">{problem.message}</p>
          {problem.hint && <p className="mt-1 text-[11px] leading-snug text-ash">{problem.hint}</p>}
          {problem.locked && (
            <Button
              variant="secondary"
              size="sm"
              className="mt-2"
              onClick={() => navigateTo('settings', 'overclock')}
            >
              See plans
            </Button>
          )}
        </div>
      )}
    </section>
  )
}

/**
 * The judge's sentence: what it is, what would leave, and whether it can run.
 * Kept local so the form owns the disclosure it shows.
 */
function useAiStatusLite(): { blocked: boolean; note: string } {
  const [state, setState] = useState<'checking' | 'ready' | 'unavailable'>('checking')
  const [note, setNote] = useState('Checking for an AI provider…')

  useEffect(() => {
    let alive = true
    api
      .aiStatus()
      .then((ai) => {
        if (!alive) return
        if (!ai.configured) {
          setState('unavailable')
          setNote('No AI provider is set: the judge is off. Add one in Settings → AI.')
          return
        }
        setState('ready')
        setNote(
          `${providerLabel(ai.provider)} · ${ai.model || 'default model'} · ${
            ai.local ? 'runs on this machine' : 'cloud — you consent before anything is sent'
          }.`,
        )
      })
      .catch(() => {
        if (!alive) return
        setState('unavailable')
        setNote('This core does not report an AI provider, so the judge is off.')
      })
    return () => {
      alive = false
    }
  }, [])

  return { blocked: state !== 'ready', note }
}

/** The list of cases, newest first, filtered to the ones still worth acting on. */
export function CasesList({
  cases,
  loading,
  problem,
  filter,
  onFilter,
  onOpen,
  onRefresh,
  nightscope,
}: {
  cases: LineupCase[]
  loading: boolean
  problem: LineupProblem | null
  filter: 'open' | 'all'
  onFilter: (next: 'open' | 'all') => void
  onOpen: (id: number) => void
  onRefresh: () => void
  /** New Nightscope hits with no case yet. */
  nightscope?: { count: number; onReview: () => void } | null
}) {
  const shown = useMemo(
    () => (filter === 'open' ? cases.filter((c) => c.status === 'open' || c.status === 'notice_ready') : cases),
    [cases, filter],
  )

  return (
    <section aria-labelledby="lineup-cases" className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id="lineup-cases" className="text-[13px] font-semibold tracking-wide text-ivory">
          Cases
        </h2>
        <div className="flex items-center gap-2">
          <div role="group" aria-label="Filter cases" className="flex border border-seam">
            {(['open', 'all'] as const).map((value) => (
              <button
                key={value}
                type="button"
                aria-pressed={filter === value}
                onClick={() => onFilter(value)}
                className={
                  filter === value
                    ? 'bg-raised px-3 py-1 text-[11px] text-ivory'
                    : 'px-3 py-1 text-[11px] text-ash hover:text-ivory'
                }
              >
                {value === 'open' ? 'Open' : 'All'}
              </button>
            ))}
          </div>
          <Button variant="ghost" size="sm" onClick={onRefresh} disabled={loading}>
            {loading ? 'Refreshing…' : 'Refresh'}
          </Button>
        </div>
      </div>

      {nightscope && nightscope.count > 0 && (
        <p className="text-[12px] text-ash">
          {nightscope.count} new possible {nightscope.count === 1 ? 'copy' : 'copies'} from Nightscope.{' '}
          <button
            type="button"
            className="underline decoration-seam underline-offset-2 hover:text-ivory"
            onClick={nightscope.onReview}
          >
            Review
          </button>
        </p>
      )}

      {problem ? (
        <div role="alert" className="border border-ember/40 px-3 py-2">
          <p className="text-[12px] text-ember">{problem.message}</p>
          {problem.hint && <p className="mt-1 text-[11px] text-ash">{problem.hint}</p>}
          <Button variant="secondary" size="sm" className="mt-2" onClick={onRefresh}>
            Try again
          </Button>
        </div>
      ) : loading && cases.length === 0 ? (
        <p className="text-[12px] text-ash">Reading your cases…</p>
      ) : shown.length === 0 ? (
        <div className="border border-seam p-5">
          <p className="text-[13px] text-ivory">
            {cases.length === 0 ? 'No cases yet.' : 'No open cases.'}
          </p>
          <p className="mt-1 max-w-[62ch] text-[12px] leading-relaxed text-ash">
            {cases.length === 0
              ? 'A case starts when you compare a suspect above, when Nightscope finds a possible copy, or from a Perimeter session that took your data.'
              : 'Switch to All to see the cases you resolved, sent or dismissed.'}
          </p>
        </div>
      ) : (
        <ul className="divide-y divide-seam/60 border border-seam">
          {shown.map((c) => (
            <li key={c.id}>
              <button
                type="button"
                onClick={() => onOpen(c.id)}
                className="flex w-full flex-wrap items-center gap-x-4 gap-y-1 px-4 py-3 text-left hover:bg-raised/60 focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-gold"
              >
                <span className="w-24 shrink-0">
                  <StrengthBadge strength={c.strength} />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-[13px] text-ivory" title={c.title || suspectLabel(c.suspect)}>
                    {c.title || suspectLabel(c.suspect)}
                  </span>
                  <span className="mt-0.5 block truncate text-[11px] text-ash">
                    {[c.host ? providerName(c.host) : '', c.lastReport?.why].filter(Boolean).join(' · ') || 'No comparison yet'}
                  </span>
                </span>
                <span className="shrink-0 text-[11px] text-ash">{STATUS_LABELS[c.status] ?? c.status}</span>
                <span className="w-28 shrink-0 text-right text-[11px] text-ash">
                  {c.lastReport?.created ? `checked ${relative(c.lastReport.created)}` : 'not checked'}
                </span>
                <span className="shrink-0 text-[11px] text-gold">View</span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}




/** "2 h ago" for a real timestamp; '' when it cannot be read. */
function relative(iso: string): string {
  const ms = Date.now() - new Date(iso).getTime()
  if (!Number.isFinite(ms)) return ''
  const s = Math.max(0, Math.round(ms / 1000))
  if (s < 60) return `${s} s ago`
  const m = Math.round(s / 60)
  if (m < 60) return `${m} min ago`
  const h = Math.round(m / 60)
  if (h < 48) return `${h} h ago`
  return `${Math.round(h / 24)} d ago`
}
