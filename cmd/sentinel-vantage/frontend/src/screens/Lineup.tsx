import { useCallback, useEffect, useRef, useState } from 'react'
import {
  api,
  CoreError,
  type LineupClaim,
  type LineupReport,
  type LineupSession,
  type LineupStage2,
  type LineupStep,
  type LineupSummary,
  type LineupSuspect,
  type LineupTripwire,
  type TripwireHit,
} from '../lib/api'
import type { AppView } from '../lib/useApps'
import type { CoreStatus } from '../lib/useCore'
import { providerLabel, useAIStatus, type AIAvailability } from '../lib/useAIStatus'
import { hasNativePicker, pickFolder } from '../lib/pickFolder'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '../components/ui/card'
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from '../components/ui/dialog'
import { cn } from '../lib/utils'

type Problem = { message: string; hint: string; unavailable: boolean }

/**
 * A suspect another screen hands to Lineup, plus the app it was found against.
 * Nightscope's "Open in Lineup" clones a repo and lands here: the module-level
 * box avoids routing state through App, and it is consumed by the mount that
 * follows the hand-off.
 */
type LineupPrefill = { appId?: number } & LineupSuspect

let pendingPrefill: LineupPrefill | null = null

/** prefillLineupSuspect hands Lineup a target; the next mount consumes it. */
export function prefillLineupSuspect(prefill: LineupPrefill) {
  pendingPrefill = prefill
}

type SuspectKind = 'url' | 'folder'

/**
 * The core answers {"error": "..."}, which lib/api turns into a CoreError.
 * A core built before the Lineup routes is a normal state this week, so 404 and
 * 501 become a plain sentence instead of an error page.
 */
function readProblem(e: unknown): Problem {
  if (e instanceof CoreError) {
    const said = e.message.trim()
    if (e.status === 404 && /app not found/i.test(said)) {
      return {
        message: 'That app no longer exists.',
        hint: 'Remove it from the list or add it again. Nothing was captured.',
        unavailable: false,
      }
    }
    if (e.status === 400 && /no url to capture/i.test(said)) {
      return {
        message: 'The original has no live address to capture.',
        hint: 'A folder app is read from disk, but the original is also walked in a browser. Give its running URL above and run again. Nothing was uploaded.',
        unavailable: false,
      }
    }
    if (e.status === 400 && /suspect folder needs its running url/i.test(said)) {
      return {
        message: 'A suspect folder needs its running address.',
        hint: 'The folder is compared on disk and captured in a browser. Add the URL it is served on above and run again. Nothing was uploaded.',
        unavailable: false,
      }
    }
    if (e.status === 404 || e.status === 501) {
      return {
        message: 'This core build has no Lineup routes yet.',
        hint: 'Comparisons start working once the Go side ships them. Nothing was uploaded.',
        unavailable: true,
      }
    }
    return {
      message: said || `The core answered ${e.status}.`,
      hint: 'Nothing was uploaded. Try again; if it keeps failing, the core log on :7710 has the reason.',
      unavailable: false,
    }
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return {
    message: said || 'The core did not answer.',
    hint: 'Lineup runs on the local core at :7710. Start it with make dev and try again. Nothing was uploaded.',
    unavailable: false,
  }
}

/** Zone-free, human date for a real ISO stamp; an unreadable one is shown as-is. */
function stamp(iso: string) {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

function percent(v: number) {
  if (!Number.isFinite(v)) return '—'
  const clamped = Math.max(0, Math.min(1, v))
  return `${Math.round(clamped * 100)}%`
}

function suspectLabel(s: LineupSuspect) {
  return s.url || s.root || 'unnamed'
}

function shortName(p: string, keep = 52) {
  return p.length > keep ? `…${p.slice(-(keep - 1))}` : p
}

/** A malformed row must not crash the report; only what the core named is shown. */
function normaliseReport(input: LineupReport): LineupReport {
  const raw = (input && typeof input === 'object' ? input : {}) as Partial<LineupReport>
  const list = <T,>(v: unknown): T[] => (Array.isArray(v) ? (v as T[]) : [])
  const tw = (raw.tripwire && typeof raw.tripwire === 'object'
    ? raw.tripwire
    : {}) as Partial<LineupTripwire>
  const verdict = (raw.verdict && typeof raw.verdict === 'object'
    ? raw.verdict
    : {}) as Partial<LineupReport['verdict']>
  return {
    id: typeof raw.id === 'number' ? raw.id : 0,
    appId: typeof raw.appId === 'number' ? raw.appId : 0,
    app: typeof raw.app === 'string' ? raw.app : '',
    suspect: raw.suspect && typeof raw.suspect === 'object' ? raw.suspect : {},
    created: typeof raw.created === 'string' ? raw.created : '',
    steps: list<LineupStep>(raw.steps),
    a11yJaccard: typeof raw.a11yJaccard === 'number' ? raw.a11yJaccard : 0,
    tripwire: {
      hits: list<TripwireHit>(tw.hits),
      sessions: list<LineupSession>(tw.sessions),
      candidates: list<LineupSession>(tw.candidates),
      skipped: Array.isArray(tw.skipped)
        ? tw.skipped.filter((s): s is string => typeof s === 'string')
        : [],
    },
    stage2: stage2Of(raw.stage2),
    verdict: {
      similarity: typeof verdict.similarity === 'number' ? verdict.similarity : 0,
      copied: verdict.copied === true,
      inconclusive: verdict.inconclusive === true,
      summary: typeof verdict.summary === 'string' ? verdict.summary : '',
    },
    witness:
      raw.witness && typeof raw.witness === 'object' && typeof raw.witness.id === 'number'
        ? raw.witness
        : null,
  }
}

/** A stage 2 that arrived half-written must not blank the report. */
function stage2Of(input: unknown): LineupStage2 | null {
  if (!input || typeof input !== 'object') return null
  const raw = input as Partial<LineupStage2>
  return {
    model: typeof raw.model === 'string' ? raw.model : '',
    runs: typeof raw.runs === 'number' ? raw.runs : 0,
    claims: Array.isArray(raw.claims) ? (raw.claims as LineupClaim[]) : [],
    dropped: typeof raw.dropped === 'number' ? raw.dropped : 0,
    error: typeof raw.error === 'string' && raw.error.trim() ? raw.error : undefined,
  }
}

function newestFirst(a: LineupSummary, b: LineupSummary) {
  const ta = Date.parse(a.created)
  const tb = Date.parse(b.created)
  if (!Number.isNaN(ta) && !Number.isNaN(tb) && ta !== tb) return tb - ta
  if (a.created !== b.created) return b.created.localeCompare(a.created)
  return b.id - a.id
}

/**
 * The ledger names a session by the mark it left behind, never by a guess.
 * Only a mark that appears in exactly one session's evidence ties a hit to it.
 */
function sessionForHit(hit: TripwireHit, sessions: LineupSession[]): LineupSession | undefined {
  const mark = hit.mark
  if (!mark) return undefined
  // "mark BM-7741-Q-K3PZ7QXR" in the ledger is the canary plus its mark; a bare
  // mark is a weaker tie, used only when no session carries the full one.
  const full = sessions.filter((s) => s.evidence.some((e) => e.includes(`${hit.canary}-${mark}`)))
  const tied = full.length > 0 ? full : sessions.filter((s) => s.evidence.some((e) => e.includes(mark)))
  return tied.length === 1 ? tied[0] : undefined
}

function download(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.rel = 'noopener'
  document.body.appendChild(a)
  a.click()
  a.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

/**
 * The AI judge switch for Lineup. It follows Dragnet's rule: a local model runs
 * in place, a cloud one waits for the user to confirm exactly what leaves.
 */
function AiJudgeToggle({
  availability,
  enabled,
  onChange,
  busy = false,
}: {
  availability: AIAvailability
  enabled: boolean
  onChange: (next: boolean) => void
  busy?: boolean
}) {
  const noteId = 'lineup-ai-judge-note'
  const ready = availability.state === 'ready' && availability.ai.configured
  const blocked = !ready || busy
  const on = ready && enabled

  function note(): string {
    if (availability.state === 'checking') return 'Checking for an AI provider…'
    if (availability.state === 'unavailable')
      return `AI judge unavailable — ${availability.message}`
    const { ai } = availability
    if (!ai.configured)
      return 'AI judge off — set SENTINEL_AI_PROVIDER=ollama, or add a cloud key.'
    const model = ai.model.trim() || 'no model set'
    return ai.local
      ? `${providerLabel(ai.provider)} · ${model} · stays on this machine`
      : `${providerLabel(ai.provider)} · ${model} · cloud — you confirm before sending`
  }

  return (
    <div className="flex max-w-[24rem] flex-col items-end gap-1">
      <button
        type="button"
        role="switch"
        aria-checked={on}
        aria-disabled={blocked}
        aria-describedby={noteId}
        onClick={() => {
          if (blocked) return
          onChange(!enabled)
        }}
        className={cn(
          'inline-flex h-9 items-center gap-2 rounded-md border px-3 text-xs transition-colors',
          on ? 'border-gold/60 bg-raised text-ivory' : 'border-seam text-ash',
          blocked ? 'cursor-not-allowed opacity-60' : 'hover:border-gold/40 hover:text-ivory',
        )}
      >
        <span aria-hidden className={cn('size-1.5 rounded-full', on ? 'bg-gold' : 'bg-ash/40')} />
        Use AI judge
        <span aria-hidden className="text-[10px] text-ash">
          {on ? 'on' : 'off'}
        </span>
      </button>
      <p id={noteId} aria-live="polite" className="text-right text-[11px] leading-snug text-ash">
        {note()}
      </p>
    </div>
  )
}

export function Lineup({ apps, status }: { apps: AppView[]; status: CoreStatus }) {
  /**
   * State, not a read with a side effect: React may run a render twice
   * (StrictMode) and a take-once accessor would hand the second pass nothing.
   * The effect clears the box after this mount has taken it.
   */
  const [prefill] = useState(pendingPrefill)
  const [selected, setSelected] = useState<number | null>(
    () => prefill?.appId ?? apps[0]?.id ?? null,
  )
  const [kind, setKind] = useState<SuspectKind>(() => (prefill?.root ? 'folder' : 'url'))
  const [target, setTarget] = useState(() => prefill?.root ?? prefill?.url ?? '')
  /** The original's live address, for an app stored as a folder with no url. */
  const [originalUrl, setOriginalUrl] = useState('')
  /** A suspect folder's running address: the core needs it to capture. */
  const [suspectUrl, setSuspectUrl] = useState('')
  const [aiOn, setAiOn] = useState(false)
  const [consentOpen, setConsentOpen] = useState(false)
  /** Offers stage 1 after the user declines to send anything to the cloud. */
  const [stage1Offer, setStage1Offer] = useState(false)
  /** True while acceptConsent runs, so closing the dialog is not read as a decline. */
  const consentAccepted = useRef(false)

  const [running, setRunning] = useState(false)
  const [runProblem, setRunProblem] = useState<Problem | null>(null)
  const [report, setReport] = useState<LineupReport | null>(null)
  const [loadingId, setLoadingId] = useState<number | null>(null)

  const [summaries, setSummaries] = useState<LineupSummary[]>([])
  const [listLoading, setListLoading] = useState(false)
  const [listProblem, setListProblem] = useState<Problem | null>(null)

  const [exporting, setExporting] = useState(false)
  const [exportProblem, setExportProblem] = useState<Problem | null>(null)

  /** One sentence per action for screen readers; the visible panels say the rest. */
  const [announcement, setAnnouncement] = useState('')

  const ai = useAIStatus(status)
  /** The app on screen, so an answer for a previous app is never shown as this one's. */
  const selectedRef = useRef<number | null>(selected)
  const listSeq = useRef(0)

  useEffect(() => {
    pendingPrefill = null
  }, [])

  useEffect(() => {
    if (selected === null && apps.length > 0) setSelected(apps[0].id)
  }, [apps, selected])

  useEffect(() => {
    selectedRef.current = selected
  }, [selected])

  // A report and its list belong to one original app; switching starts clean.
  useEffect(() => {
    setReport(null)
    setRunProblem(null)
    setExportProblem(null)
    setAnnouncement('')
    setSummaries([])
    setListProblem(null)
    setConsentOpen(false)
    setStage1Offer(false)
    setOriginalUrl('')
  }, [selected])

  const loadList = useCallback(async (appId: number, quiet = false) => {
    const mine = ++listSeq.current
    if (!quiet) setListLoading(true)
    try {
      const list = await api.lineupReports(appId)
      if (mine !== listSeq.current || appId !== selectedRef.current) return
      setSummaries(Array.isArray(list) ? [...list].sort(newestFirst) : [])
      setListProblem(null)
    } catch (e) {
      if (mine !== listSeq.current || appId !== selectedRef.current) return
      const problem = readProblem(e)
      setListProblem(problem)
      if (problem.unavailable) setSummaries([])
    } finally {
      if (mine === listSeq.current) setListLoading(false)
    }
  }, [])

  useEffect(() => {
    if (selected === null || status !== 'online') return
    void loadList(selected)
  }, [selected, status, loadList])

  const suspectInput = target.trim()

  async function run(opts?: { ai?: boolean; consent?: boolean }) {
    if (selected === null || running || suspectInput === '') return
    const appId = selected
    const suspect: LineupSuspect =
      kind === 'url'
        ? { url: suspectInput }
        : { root: suspectInput, ...(suspectUrl.trim() ? { url: suspectUrl.trim() } : {}) }
    const name = apps.find((a) => a.id === appId)?.name ?? 'the app'
    setRunning(true)
    setRunProblem(null)
    setExportProblem(null)
    setAnnouncement(`Comparing ${name} with ${suspectInput}. Capturing both now.`)
    try {
      const next = normaliseReport(
        await api.lineupRun({
          appId,
          // Only a folder app needs to be told where to capture the original.
          ...(originalUrl.trim() ? { originalUrl: originalUrl.trim() } : {}),
          suspect,
          ...opts,
        }),
      )
      if (appId !== selectedRef.current) return
      setReport(next)
      await loadList(appId, true)
      setAnnouncement(
        next.verdict.inconclusive
          ? `Comparison finished but a capture failed, so it is inconclusive at similarity ${percent(next.verdict.similarity)}. Check the steps for failed captures.`
          : next.verdict.copied
            ? `Comparison finished. Copying found, similarity ${percent(next.verdict.similarity)}, ${next.tripwire.hits.length} Tripwire hits.`
            : `Comparison finished. No copying found, similarity ${percent(next.verdict.similarity)}.`,
      )
    } catch (e) {
      if (appId !== selectedRef.current) return
      const problem = readProblem(e)
      setRunProblem(problem)
      setAnnouncement(`Comparison failed: ${problem.message}`)
    } finally {
      setRunning(false)
    }
  }

  /**
   * Every run goes through here. Without the judge it is stage 1 only; with it,
   * a local model needs no confirmation and a cloud one does — the run waits
   * for the user to approve what leaves this machine.
   */
  function startRun() {
    if (selected === null || running || suspectInput === '') return
    if (!aiOn || ai.state !== 'ready' || !ai.ai.configured) {
      void run()
      return
    }
    if (ai.ai.local) {
      void run({ ai: true })
      return
    }
    setStage1Offer(false)
    consentAccepted.current = false
    setConsentOpen(true)
  }

  async function acceptConsent() {
    consentAccepted.current = true
    setConsentOpen(false)
    await run({ ai: true, consent: true })
  }

  /** Not now / Esc / overlay close: the user declined, so offer stage 1 alone. */
  function changeConsentOpen(open: boolean) {
    setConsentOpen(open)
    if (open) return
    if (!consentAccepted.current) setStage1Offer(true)
    consentAccepted.current = false
  }

  async function openReport(id: number) {
    if (selected === null) return
    const appId = selected
    setLoadingId(id)
    setRunProblem(null)
    setExportProblem(null)
    try {
      const next = normaliseReport(await api.lineupReport(id))
      if (appId !== selectedRef.current) return
      setReport(next)
      setAnnouncement(`Opened the comparison from ${stamp(next.created)}.`)
    } catch (e) {
      if (appId !== selectedRef.current) return
      setRunProblem(readProblem(e))
    } finally {
      setLoadingId(null)
    }
  }

  async function exportPack() {
    if (!report || exporting) return
    setExporting(true)
    setExportProblem(null)
    try {
      const blob = await api.lineupExport(report.id)
      download(blob, `lineup-evidence-${report.id}.zip`)
      setAnnouncement('Evidence pack downloaded.')
    } catch (e) {
      const problem = readProblem(e)
      setExportProblem(problem)
      setAnnouncement(`Export failed: ${problem.message}`)
    } finally {
      setExporting(false)
    }
  }

  const app = apps.find((a) => a.id === selected)
  const unavailable = listProblem?.unavailable ?? false
  // Capture walks the original in a browser, so a folder app must be told where
  // it is served; a suspect folder likewise. Without it the core answers 400.
  const needsOriginalUrl = Boolean(app && !app.isURL && originalUrl.trim() === '')
  const needsSuspectUrl = kind === 'folder' && suspectUrl.trim() === ''
  const blockedReason =
    status !== 'online'
      ? 'The core is offline, so nothing can be captured.'
      : selected === null
        ? apps.length === 0
          ? 'Add an app first — a comparison needs an original.'
          : 'Pick the original app above.'
        : unavailable
          ? 'This core build has no Lineup routes yet.'
          : needsOriginalUrl
            ? 'Give the original’s live URL — a folder app has none of its own.'
            : needsSuspectUrl
              ? 'Give the suspect folder’s running URL.'
              : null

  return (
    <>
      <div className="mb-6">
        <h1 className="text-xl font-semibold">Lineup</h1>
        <p className="mt-1 text-sm text-ash">
          Puts your app and a suspected clone side by side — screenshots, page structure, Tripwire
          marks — and packages the evidence you would hand to someone who can act on it.
        </p>
      </div>

      <p role="status" className="sr-only">
        {announcement}
      </p>

      {status !== 'online' && (
        <div className="mb-5 rounded-md border border-seam bg-basalt px-4 py-3 text-sm text-ash">
          <span className="font-medium text-ivory">Vantage core is not running.</span> Lineup
          captures both apps from the core on{' '}
          <code className="font-mono text-ivory">:7710</code>; start it with{' '}
          <code className="font-mono text-ivory">make dev</code> and this screen fills in.
        </div>
      )}

      {apps.length === 0 && (
        <Card className="py-10 text-center">
          <CardTitle className="text-base">Nothing to compare yet</CardTitle>
          <CardBody className="mx-auto mt-2 max-w-md">
            Add the original on the Apps screen first. Lineup compares it with a suspected clone —
            a live URL or a folder of source.
          </CardBody>
        </Card>
      )}

      {apps.length > 0 && (
        <form
          className="mb-5"
          onSubmit={(e) => {
            e.preventDefault()
            startRun()
          }}
        >
          <div className="mb-4">
            <div className="mb-1.5 text-[10px] uppercase tracking-widest text-ash">Original</div>
            <div className="flex flex-wrap gap-2" role="group" aria-label="Original app">
              {apps.map((a) => (
                <button
                  key={a.id}
                  type="button"
                  aria-pressed={a.id === selected}
                  aria-label={`${a.name}, ${a.isURL ? 'link' : 'folder'}`}
                  onClick={() => setSelected(a.id)}
                  className={cn(
                    'rounded-md border px-3 py-1.5 text-xs',
                    a.id === selected
                      ? 'border-gold/50 bg-raised font-medium text-ivory'
                      : 'border-seam text-ash hover:text-ivory',
                  )}
                >
                  {a.id === selected && (
                    <span aria-hidden className="mr-1.5 text-gold">
                      ✓
                    </span>
                  )}
                  {a.name}
                  <span className="ml-2 text-ash">{a.isURL ? 'link' : 'folder'}</span>
                </button>
              ))}
            </div>
          </div>

          {app && !app.isURL && (
            <div className="mb-4">
              <label
                htmlFor="lineup-original-url"
                className="mb-1.5 block text-[10px] uppercase tracking-widest text-ash"
              >
                Original URL
              </label>
              <input
                id="lineup-original-url"
                value={originalUrl}
                onChange={(e) => setOriginalUrl(e.target.value)}
                placeholder="http://localhost:8080/"
                spellCheck={false}
                className="h-9 w-full rounded-md border border-seam bg-void px-3 text-sm text-ivory placeholder:text-ash/60"
              />
              <p className="mt-1.5 text-[11px] text-ash/70">
                {app.name} is stored as a folder, so capture has no address for it. Give the URL it
                runs on; its source stays the same.
              </p>
            </div>
          )}

          <div className="mb-1.5 text-[10px] uppercase tracking-widest text-ash">Suspect</div>
          <div
            role="tablist"
            aria-label="Suspect source"
            className="mb-2 inline-flex gap-1 rounded-md border border-seam p-1"
          >
            {(['url', 'folder'] as SuspectKind[]).map((k) => (
              <button
                key={k}
                type="button"
                role="tab"
                aria-selected={kind === k}
                onClick={() => setKind(k)}
                className={cn(
                  'rounded px-3 py-1 text-xs',
                  kind === k ? 'bg-raised text-ivory' : 'text-ash hover:text-ivory',
                )}
              >
                {k === 'url' ? 'URL' : 'Folder'}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-start gap-3">
            <div className="min-w-[16rem] flex-1">
              <label htmlFor="lineup-suspect" className="sr-only">
                {kind === 'url' ? 'Suspect URL' : 'Suspect folder path'}
              </label>
              <input
                id="lineup-suspect"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder={
                  kind === 'url'
                    ? 'http://127.0.0.1:8090'
                    : '/Users/you/code/suspected-clone'
                }
                spellCheck={false}
                className="h-9 w-full rounded-md border border-seam bg-void px-3 text-sm text-ivory placeholder:text-ash/60"
              />
              {kind === 'folder' && !hasNativePicker() && (
                <p className="mt-1.5 text-[11px] text-ash/70">
                  Paste the full path. The native picker is in the desktop window.
                </p>
              )}
            </div>
            {kind === 'folder' && hasNativePicker() && (
              <Button
                type="button"
                variant="secondary"
                onClick={async () => {
                  const dir = await pickFolder()
                  if (dir) setTarget(dir)
                }}
              >
                Browse…
              </Button>
            )}
          </div>

          {kind === 'folder' && (
            <div className="mt-3">
              <label
                htmlFor="lineup-suspect-url"
                className="mb-1.5 block text-[10px] uppercase tracking-widest text-ash"
              >
                Suspect running URL
              </label>
              <input
                id="lineup-suspect-url"
                value={suspectUrl}
                onChange={(e) => setSuspectUrl(e.target.value)}
                placeholder="http://127.0.0.1:8090"
                spellCheck={false}
                className="h-9 w-full rounded-md border border-seam bg-void px-3 text-sm text-ivory placeholder:text-ash/60"
              />
              <p className="mt-1.5 text-[11px] text-ash/70">
                The folder is compared on disk and captured in a browser. Add the URL it is served
                on.
              </p>
            </div>
          )}

          <div className="mt-5 flex flex-wrap items-start justify-between gap-3">
            <div className="flex flex-col gap-1.5">
              <AiJudgeToggle
                availability={ai}
                enabled={aiOn}
                onChange={setAiOn}
                busy={running}
              />
            </div>
            <div className="flex flex-col items-end gap-1.5">
              <Button
                type="submit"
                variant="primary"
                disabled={
                  status !== 'online' ||
                  selected === null ||
                  running ||
                  suspectInput === '' ||
                  unavailable ||
                  needsOriginalUrl ||
                  needsSuspectUrl
                }
                aria-describedby={blockedReason ? 'lineup-run-why' : undefined}
              >
                {running ? 'Comparing…' : 'Run Lineup'}
              </Button>
              {blockedReason && (
                <p id="lineup-run-why" className="max-w-[240px] text-right text-[11px] text-ash">
                  {blockedReason}
                </p>
              )}
            </div>
          </div>
        </form>
      )}

      {runProblem && (
        <div role="alert" className="mb-5 rounded-md border border-ember/40 bg-basalt px-4 py-3">
          <p className="text-sm text-ember">{runProblem.message}</p>
          <p className="mt-1 text-xs text-ash">{runProblem.hint}</p>
        </div>
      )}

      {stage1Offer && (
        <div className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-md border border-seam bg-basalt px-4 py-3">
          <p className="text-sm text-ash">
            Stage 1 compares the screenshots, the page structure and the Tripwire marks. Nothing
            leaves this machine.
          </p>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => {
              setStage1Offer(false)
              setAiOn(false)
              void run()
            }}
            disabled={running}
          >
            Compare without the AI judge
          </Button>
        </div>
      )}

      {listProblem && !listProblem.unavailable && (
        <div role="alert" className="mb-5 rounded-md border border-ember/40 bg-basalt px-4 py-3">
          <p className="text-sm text-ember">{listProblem.message}</p>
          <p className="mt-1 text-xs text-ash">{listProblem.hint}</p>
        </div>
      )}

      {listProblem?.unavailable && (
        <div className="mb-5 rounded-md border border-seam bg-basalt px-4 py-3 text-sm text-ash">
          <span className="font-medium text-ivory">{listProblem.message}</span> {listProblem.hint}
        </div>
      )}

      {running && !report && (
        <p className="mb-4 text-sm text-ash">
          Capturing {app?.name ?? 'the original'} and {suspectInput || 'the suspect'}…
        </p>
      )}

      {report && (
        <>
          <ReportHeader
            report={report}
            exporting={exporting}
            onExport={() => void exportPack()}
          />
          {exportProblem && (
            <div role="alert" className="mb-5 rounded-md border border-ember/40 bg-basalt px-4 py-3">
              <p className="text-sm text-ember">{exportProblem.message}</p>
              <p className="mt-1 text-xs text-ash">{exportProblem.hint}</p>
            </div>
          )}

          <div className="grid gap-5 lg:grid-cols-[240px_1fr]">
            <VerdictCard report={report} />
            <div className="space-y-4">
              <TripwireCard tripwire={report.tripwire} />
              <StepsCard report={report} />
              <Stage2Card stage2={report.stage2} />
            </div>
          </div>
        </>
      )}

      <section aria-labelledby="lineup-past" className="mt-8">
        <div className="mb-2 flex items-baseline justify-between gap-3">
          <h2 id="lineup-past" className="text-[11px] uppercase tracking-widest text-ash">
            Past reports
          </h2>
          {selected !== null && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => void loadList(selected)}
              disabled={status !== 'online' || listLoading}
            >
              {listLoading ? 'Refreshing…' : 'Refresh'}
            </Button>
          )}
        </div>

        {selected !== null && listLoading && summaries.length === 0 && !listProblem && (
          <p role="status" className="text-sm text-ash">
            Reading past comparisons…
          </p>
        )}

        {selected !== null && !listLoading && !listProblem && summaries.length === 0 && (
          <p className="text-sm text-ash">
            No comparisons for {app?.name ?? 'this app'} yet. Run Lineup against a suspect to keep
            one here.
          </p>
        )}

        {summaries.length > 0 && (
          <ul className="space-y-2">
            {summaries.map((s) => (
              <li key={s.id}>
                <Card className="flex flex-wrap items-center justify-between gap-3 py-3">
                  <div className="min-w-0">
                    <p className="truncate font-mono text-[11px] text-ivory" title={suspectLabel(s.suspect)}>
                      {shortName(suspectLabel(s.suspect))}
                    </p>
                    <p className="mt-0.5 text-[11px] text-ash">
                      <time dateTime={s.created}>{stamp(s.created)}</time>
                      <span aria-hidden> · </span>
                      similarity {percent(s.similarity)}
                      <span aria-hidden> · </span>
                      {s.hits} {s.hits === 1 ? 'Tripwire hit' : 'Tripwire hits'}
                    </p>
                  </div>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={() => void openReport(s.id)}
                    disabled={status !== 'online' || loadingId !== null}
                  >
                    {loadingId === s.id ? 'Opening…' : 'Open'}
                    <span className="sr-only"> the comparison from {stamp(s.created)}</span>
                  </Button>
                </Card>
              </li>
            ))}
          </ul>
        )}
      </section>

      <ConsentDialog
        open={consentOpen}
        onOpenChange={changeConsentOpen}
        originalName={app?.name ?? 'the original'}
        suspect={suspectInput}
        provider={ai.state === 'ready' ? providerLabel(ai.ai.provider) : 'the cloud model'}
        model={ai.state === 'ready' ? ai.ai.model : ''}
        onAccept={() => void acceptConsent()}
        busy={running}
      />
    </>
  )
}

/** What was compared, when, and the one action that leaves this screen. */
function ReportHeader({
  report,
  exporting,
  onExport,
}: {
  report: LineupReport
  exporting: boolean
  onExport: () => void
}) {
  return (
    <div className="mb-5 flex flex-wrap items-start justify-between gap-4">
      <div className="min-w-0">
        <h2 className="text-sm font-semibold text-ivory">
          {report.app || 'Original'} vs{' '}
          <span className="font-mono text-xs font-normal text-ash" title={suspectLabel(report.suspect)}>
            {shortName(suspectLabel(report.suspect), 60)}
          </span>
        </h2>
        <p className="mt-1 text-[11px] text-ash">
          <time dateTime={report.created}>{stamp(report.created)}</time>
          <span aria-hidden> · </span>
          report #{report.id}
          {report.witness && (
            <>
              <span aria-hidden> · </span>
              Witness digest{' '}
              <code className="font-mono text-ivory" title={report.witness.digest}>
                {report.witness.digest.slice(0, 16)}…
              </code>
            </>
          )}
        </p>
      </div>
      <Button type="button" variant="secondary" onClick={onExport} disabled={exporting}>
        {exporting ? 'Packing…' : 'Export evidence pack'}
      </Button>
    </div>
  )
}

/** The headline: how alike the two are, and whether that is copying. */
function VerdictCard({ report }: { report: LineupReport }) {
  const { verdict } = report
  const pct = percent(verdict.similarity)
  const inconclusive = verdict.inconclusive === true
  // The core scores 50/50 without a usable stage 2 and 40/30/30 with it. A
  // function claim is a feature the judge itself said copyright does not
  // protect, so it never moves the score.
  const protective = (report.stage2?.claims ?? []).filter((c) => c.protectability !== 'function')
  const judged = Boolean(report.stage2 && !report.stage2.error && protective.length > 0)
  const comparable = report.steps.filter((s) => (s.status ?? 'ok') === 'ok').length
  const weightCopy =
    comparable === 0
      ? 'No step was captured on both sides, so similarity is the accessibility overlap alone; it is not a copying verdict.'
      : judged
        ? "Similarity weighs screenshots 40%, page structure 30% and the AI judge's protectable features 30%."
        : report.stage2?.error
          ? 'Similarity weighs screenshots 50% and page structure 50%; the AI judge failed and its error is recorded below.'
          : report.stage2
            ? report.stage2.claims.length > 0
              ? 'Similarity weighs screenshots 50% and page structure 50%; every AI judge claim was function, which the verdict does not weigh.'
              : 'Similarity weighs screenshots 50% and page structure 50%; the AI judge cited nothing it could stand behind.'
            : 'Similarity weighs screenshots 50% and page structure 50%; the AI judge did not run.'
  return (
    <Card className="h-fit">
      <h2 className="text-[10px] uppercase tracking-widest text-ash">Verdict</h2>
      <div className="mt-2 flex items-baseline gap-2">
        <span
          className={cn(
            'font-display text-5xl leading-none',
            verdict.copied ? 'text-ember' : inconclusive ? 'text-ash' : 'text-gold',
          )}
        >
          {pct}
        </span>
        <span className="text-[11px] text-ash">similar</span>
      </div>
      <div className="mt-3">
        <Badge tone={verdict.copied ? 'ember' : inconclusive ? 'ash' : 'gold'}>
          {verdict.copied ? 'Copied' : inconclusive ? 'Inconclusive' : 'No copying found'}
        </Badge>
      </div>
      {inconclusive && !verdict.copied && (
        <p className="mt-3 text-xs leading-snug text-ash">
          A step could not be captured, so part of the comparison never ran. That is not evidence
          of copying in either direction. Check the failed steps below.
        </p>
      )}
      {verdict.summary && (
        <p className="mt-3 text-xs leading-snug text-ash">{verdict.summary}</p>
      )}

      <dl className="mt-4 space-y-1 border-t border-seam pt-3 text-[11px]">
        <div className="flex justify-between gap-2">
          <dt className="text-ash">Page structure (a11y Jaccard)</dt>
          <dd className="text-ivory">{percent(report.a11yJaccard)}</dd>
        </div>
        <div className="flex justify-between gap-2">
          <dt className="text-ash">Steps compared</dt>
          <dd className="text-ivory">
            {comparable} of {report.steps.length}
          </dd>
        </div>
        <div className="flex justify-between gap-2">
          <dt className="text-ash">Tripwire hits</dt>
          <dd className={cn(report.tripwire.hits.length > 0 ? 'text-ember' : 'text-ivory')}>
            {report.tripwire.hits.length}
          </dd>
        </div>
        <div className="flex justify-between gap-2">
          <dt className="text-ash">Stage 2 claims</dt>
          <dd className="text-ivory">
            {report.stage2 ? (report.stage2.error ? 'failed' : report.stage2.claims.length) : 'not run'}
          </dd>
        </div>
      </dl>
      <p className="mt-3 border-t border-seam pt-2 text-[10px] leading-snug text-ash">
        {weightCopy} The evidence pack states the same.
      </p>
    </Card>
  )
}

/** Marks the suspect carries, the session behind each, and the demo sentence. */
function TripwireCard({ tripwire }: { tripwire: LineupTripwire }) {
  const { hits, sessions } = tripwire
  const candidates = tripwire.candidates ?? []
  const skipped = tripwire.skipped ?? []
  // The demo sentence: one real SKU, the session that was served it, and when.
  const lead = hits.find((h) => h.kind === 'sku') ?? hits[0]
  const leadSession = lead ? sessionForHit(lead, sessions) : undefined

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Tripwire</CardTitle>
          <p className="mt-1 text-xs text-ash">
            Marks your app planted, found in the suspect. A mark ties a copy to the session that
            took it.
          </p>
        </div>
        <Badge tone={hits.length > 0 ? 'ember' : 'ash'}>
          {hits.length} {hits.length === 1 ? 'hit' : 'hits'}
        </Badge>
      </CardHeader>

      {hits.length === 0 ? (
        <CardBody>
          No stored canary or watermark appears in the suspect. That is what an independent app
          looks like.
        </CardBody>
      ) : (
        <>
          {lead && (
            <p className="mb-3 rounded-md border border-ember/30 bg-void px-3 py-2 text-sm text-ivory">
              Tripwire found:{' '}
              <span className="text-ember">
                {lead.kind === 'sku' ? 'SKU' : lead.kind} {lead.canary}
              </span>
              {leadSession ? (
                <>
                  {' '}— served only to session{' '}
                  <code className="font-mono text-gold">{leadSession.session}</code>
                  {leadSession.firstSeen && (
                    <>
                      {' '}on{' '}
                      <time dateTime={leadSession.firstSeen}>
                        {stamp(leadSession.firstSeen)}
                      </time>
                    </>
                  )}
                </>
              ) : (
                <> — no session in the ledger matches this mark</>
              )}
              .
            </p>
          )}

          <div className="scroll-thin -mx-1 overflow-x-auto px-1">
            <table className="w-full border-collapse text-left text-sm">
              <caption className="sr-only">Tripwire marks found in the suspect</caption>
              <thead>
                <tr className="text-[10px] uppercase tracking-widest text-ash">
                  <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">Canary</th>
                  <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">Kind</th>
                  <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">Mark</th>
                  <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">Where</th>
                  <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">Session</th>
                  <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">First seen</th>
                </tr>
              </thead>
              <tbody>
                {hits.map((h, i) => {
                  const session = sessionForHit(h, sessions)
                  return (
                    <tr key={`${h.canary}-${h.mark ?? ''}-${h.where}-${i}`} className="align-top">
                      <th scope="row" className="border-b border-seam/60 px-2 py-2 text-left">
                        <code className="font-mono text-[12px] text-gold">{h.canary}</code>
                      </th>
                      <td className="border-b border-seam/60 px-2 py-2 text-xs text-ash">
                        {h.kind}
                      </td>
                      <td className="border-b border-seam/60 px-2 py-2 font-mono text-[11px] text-ivory">
                        {h.mark || '—'}
                      </td>
                      <td className="border-b border-seam/60 px-2 py-2 font-mono text-[11px] text-ivory/90">
                        {h.where || '—'}
                      </td>
                      <td className="border-b border-seam/60 px-2 py-2 font-mono text-[11px] text-gold">
                        {session?.session ?? '—'}
                      </td>
                      <td className="border-b border-seam/60 px-2 py-2 text-[11px] text-ash">
                        {session?.firstSeen ? (
                          <time dateTime={session.firstSeen}>{stamp(session.firstSeen)}</time>
                        ) : (
                          '—'
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>

          {sessions.length > 0 && (
            <div className="mt-4">
              <h3 className="mb-2 text-[11px] uppercase tracking-widest text-ash">
                Matched sessions · {sessions.length}
              </h3>
              <ul className="space-y-2">
                {sessions.map((s) => (
                  <li key={s.session} className="rounded-md border border-seam bg-void px-3 py-2">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <code className="font-mono text-[12px] text-gold">{s.session}</code>
                      {s.firstSeen && (
                        <span className="text-[11px] text-ash">
                          first seen <time dateTime={s.firstSeen}>{stamp(s.firstSeen)}</time>
                        </span>
                      )}
                    </div>
                    {s.evidence.length > 0 && (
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
            </div>
          )}

          {candidates.length > 0 && (
            <div className="mt-4">
              <h3 className="mb-2 text-[11px] uppercase tracking-widest text-ash">
                Possible sessions · {candidates.length}
              </h3>
              <p className="mb-2 text-[11px] text-ash">
                The watermark only suggests these; an ambiguous mark is not proof.
              </p>
              <ul className="space-y-2">
                {candidates.map((s) => (
                  <li key={s.session} className="rounded-md border border-seam/60 px-3 py-2">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <code className="font-mono text-[12px] text-ivory">{s.session}</code>
                      {s.firstSeen && (
                        <span className="text-[11px] text-ash">
                          first seen <time dateTime={s.firstSeen}>{stamp(s.firstSeen)}</time>
                        </span>
                      )}
                    </div>
                    {s.evidence.length > 0 && (
                      <ul className="mt-1 space-y-0.5">
                        {s.evidence.map((e, i) => (
                          <li key={`${s.session}-c${i}`} className="text-[11px] text-ash">
                            {e}
                          </li>
                        ))}
                      </ul>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}

      {skipped.length > 0 && (
        <p className="mt-3 border-t border-seam pt-2 text-[11px] leading-snug text-ash">
          Not decoded (too large or unreadable): {skipped.join(', ')}. A mark in them was not looked
          for, so their absence is not evidence.
        </p>
      )}
    </Card>
  )
}

/** Original and suspect at the same recorded step, with how far their hashes are. */
function StepsCard({ report }: { report: LineupReport }) {
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Steps</CardTitle>
          <p className="mt-1 text-xs text-ash">
            The same flow run on both apps. The pHash distance compares the screenshots: 0 is
            identical, higher is less alike. A step with no screenshot on one side is not scored.
          </p>
        </div>
        <Badge tone="ash">{report.steps.length} steps</Badge>
      </CardHeader>

      {report.steps.length === 0 ? (
        <CardBody>No steps were captured, so there is nothing to compare visually.</CardBody>
      ) : (
        <ol className="space-y-4">
          {report.steps.map((step, i) => {
            // The core marks how each step was captured: a control the copy had
            // no equivalent of, a page that would not load, or a normal capture.
            // An older report has no status and reads as ok.
            const status = step.status ?? 'ok'
            // The core writes the maximum distance (64) when one side had no
            // screenshot: that is a missing capture, never a similarity score.
            const noCapture =
              status !== 'ok' || !step.originalShot || !step.suspectShot || step.phashDistance >= 64
            const label =
              status === 'capture_error'
                ? 'capture failed'
                : status === 'missing_control'
                  ? 'control not found'
                  : noCapture
                    ? 'no capture'
                    : ''
            return (
              <li key={`${step.name}-${i}`} className="rounded-md border border-seam bg-void p-3">
                <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2">
                  <h3 className="text-sm font-medium text-ivory">{step.name || `Step ${i + 1}`}</h3>
                  <span className="text-[11px] text-ash">
                    {label ? (
                      <>
                        {label}
                        {step.error && (
                          <span className="text-ash/80"> — {step.error}</span>
                        )}
                      </>
                    ) : (
                      <>
                        pHash distance{' '}
                        <span className="font-mono text-ivory">{step.phashDistance}</span>
                      </>
                    )}
                  </span>
                </div>
                <div className="grid gap-2 sm:grid-cols-2">
                  <Shot id={report.id} name={step.originalShot} label="Original" step={step.name} />
                  <Shot id={report.id} name={step.suspectShot} label="Suspect" step={step.name} />
                </div>
              </li>
            )
          })}
        </ol>
      )}
    </Card>
  )
}

function Shot({
  id,
  name,
  label,
  step,
}: {
  id: number
  name: string
  label: string
  step: string
}) {
  return (
    <figure>
      <figcaption className="mb-1 text-[10px] uppercase tracking-widest text-ash">{label}</figcaption>
      {name ? (
        <img
          src={api.lineupShotURL(id, name)}
          alt={`${label} screenshot at ${step}`}
          loading="lazy"
          className="w-full rounded border border-seam bg-black object-cover"
        />
      ) : (
        <p className="rounded border border-dashed border-seam px-3 py-6 text-center text-[11px] text-ash">
          No screenshot for this step
        </p>
      )}
    </figure>
  )
}

const protectabilityTone: Record<LineupClaim['protectability'], 'gold' | 'ash'> = {
  expression: 'gold',
  mixed: 'ash',
  function: 'ash',
}

/** What the vision judge compared, twice, with only the cited claims kept. */
function Stage2Card({ stage2 }: { stage2: LineupStage2 | null }) {
  const failed = Boolean(stage2?.error)
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Stage 2 · AI judge</CardTitle>
          <p className="mt-1 text-xs text-ash">
            A vision model compares one (step, area) at a time and must cite an accessibility name
            it saw. It runs twice with the order swapped; a claim whose evidence is not in that
            step is dropped.
          </p>
        </div>
        <Badge tone={stage2 ? (failed ? 'ember' : 'gold') : 'ash'}>
          {stage2 ? (failed ? 'failed' : 'ran') : 'not run'}
        </Badge>
      </CardHeader>

      {!stage2 ? (
        <CardBody>
          Stage 2 did not run for this comparison. Turn on <em>Use AI judge</em> and run it again
          to compare features, not just pixels.
        </CardBody>
      ) : (
        <>
          <p className="mb-3 text-[11px] text-ash">
            Model <span className="font-mono text-ivory">{stage2.model || 'unnamed'}</span>
            <span aria-hidden> · </span>
            {stage2.runs} {stage2.runs === 1 ? 'run' : 'runs'}
            {stage2.dropped > 0 && (
              <>
                <span aria-hidden> · </span>
                {stage2.dropped} claim{stage2.dropped === 1 ? '' : 's'} dropped for no evidence
              </>
            )}
          </p>

          {stage2.error && (
            <p className="mb-3 rounded-md border border-ember/30 bg-void px-3 py-2 text-[11px] leading-snug text-ash">
              The judge failed: <span className="font-mono text-ivory">{stage2.error}</span>. The
              screenshots, structure comparison and Tripwire decode above were still recorded.
            </p>
          )}

          {stage2.claims.length === 0 ? (
            <p className="text-sm text-ash">
              {failed
                ? 'No claims were made because the judge did not finish.'
                : 'The judge cited nothing it could stand behind, so there is no feature claim to show.'}
            </p>
          ) : (
            <div className="scroll-thin -mx-1 overflow-x-auto px-1">
              <table className="w-full border-collapse text-left text-sm">
                <caption className="sr-only">Feature claims from the AI judge</caption>
                <thead>
                  <tr className="text-[10px] uppercase tracking-widest text-ash">
                    <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">Feature</th>
                    <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">Where</th>
                    <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">Protectability</th>
                    <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">Similarity</th>
                    <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">Evidence</th>
                    <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">Rationale</th>
                  </tr>
                </thead>
                <tbody>
                  {stage2.claims.map((c, i) => {
                    const evidence = [...(c.evidence_nodes ?? []), ...(c.evidence_regions ?? [])]
                    return (
                      <tr key={`${c.step}-${c.area}-${i}`} className="align-top">
                        <th scope="row" className="border-b border-seam/60 px-2 py-2 text-left text-[12px] text-ivory">
                          {c.feature || c.area}
                        </th>
                        <td className="border-b border-seam/60 px-2 py-2 text-[11px] text-ash">
                          {c.step || '—'} · {c.area || '—'}
                        </td>
                        <td className="border-b border-seam/60 px-2 py-2">
                          <Badge tone={protectabilityTone[c.protectability] ?? 'ash'}>
                            {c.protectability}
                          </Badge>
                        </td>
                        <td className="border-b border-seam/60 px-2 py-2 font-mono text-[11px] text-ivory">
                          {percent(c.similarity)}
                        </td>
                        <td className="border-b border-seam/60 px-2 py-2">
                          {evidence.length > 0 ? (
                            <ul className="space-y-0.5">
                              {evidence.map((e, j) => (
                                <li key={`${e}-${j}`} className="font-mono text-[10px] text-ash">
                                  {e}
                                </li>
                              ))}
                            </ul>
                          ) : (
                            <span className="text-[11px] text-ash">none cited</span>
                          )}
                        </td>
                        <td className="border-b border-seam/60 px-2 py-2 text-[11px] text-ash">
                          {c.rationale || '—'}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </Card>
  )
}

/**
 * The cloud gate. Lineup has no redacted-code preview to show, so it states
 * exactly what the run sends: a screenshot of each recorded step and the
 * accessibility text of both apps — nothing else.
 */
function ConsentDialog({
  open,
  onOpenChange,
  originalName,
  suspect,
  provider,
  model,
  onAccept,
  busy,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  originalName: string
  suspect: string
  provider: string
  model: string
  onAccept: () => void
  busy: boolean
}) {
  return (
    <Dialog open={open} onOpenChange={(next) => !busy && onOpenChange(next)}>
      <DialogContent aria-describedby="lineup-consent-desc" className="w-[min(560px,calc(100vw-2rem))]">
        <DialogTitle>Send screenshots and page text to the cloud model?</DialogTitle>
        <DialogDescription id="lineup-consent-desc">
          The AI judge compares {originalName} and {suspect} feature by feature. It reads only the
          evidence below, with no tools and no code.
        </DialogDescription>

        <ul className="mt-4 list-disc space-y-1 pl-5 text-sm text-ivory">
          <li>A screenshot of each recorded step for {originalName}.</li>
          <li>A screenshot of the same step for the suspect.</li>
          <li>The accessibility text of both apps — element roles and names, not source.</li>
        </ul>
        <p className="mt-3 text-[11px] text-ash">
          Model <span className="font-mono text-ivory">{model || 'the configured cloud model'}</span>{' '}
          via {provider}. Approving sends this comparison; nothing else leaves this machine.
        </p>

        <div className="mt-5 flex flex-wrap justify-end gap-2">
          <DialogClose asChild>
            <Button type="button" variant="ghost" disabled={busy}>
              Not now
            </Button>
          </DialogClose>
          <Button type="button" variant="primary" onClick={onAccept} disabled={busy}>
            {busy ? 'Comparing…' : 'Send and compare'}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}
