import { Fragment, useEffect, useRef, useState } from 'react'
import { api, type ApplyResult, type Finding, type ScanReport } from '../lib/api'
import type { AppView } from '../lib/useApps'
import { ChevronDown } from 'lucide-react'
import { AiTriageToggle } from '../components/AiTriageToggle'
import { ConsentDialog } from '../components/ConsentDialog'
import { FixDialog } from '../components/FixDialog'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '../components/ui/card'
import { useAIStatus } from '../lib/useAIStatus'
import { copyText } from '../lib/clipboard'
import type { CoreStatus } from '../lib/useCore'
import { cn } from '../lib/utils'
import { useAppSelection } from '../lib/appSelection'

const categoryLabel: Record<Finding['category'], string> = {
  secret: 'Secret in the bundle',
  logic_in_client: 'Business logic in the client',
  sourcemap: 'Source map shipped',
  endpoint_map: 'Endpoint map',
  prompt_leak: 'Prompt leaked',
  debug_artifact: 'Debug leftover',
}

const severityTone: Record<Finding['severity'], string> = {
  critical: 'bg-ember text-void border-ember',
  high: 'border-ember/70 text-ember',
  medium: 'border-ash/40 text-ivory',
  low: 'border-seam text-ash',
}

const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const

const severityRail: Record<Finding['severity'], string> = {
  critical: 'bg-ember',
  high: 'bg-ember/70',
  medium: 'bg-ash/40',
  low: 'bg-seam',
}

function shortLocation(f: Finding) {
  const l = f.location
  const where = l.url || l.file || ''
  return l.line ? `${where}:${l.line}` : where
}

/** Wall-clock time of a scan, HH:MM. */
function clock(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return 'unknown time'
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

/** A note is about AI triage if the core names it; the core owns the wording. */
function isTriageNote(n: string) {
  return /\b(ai|triage|llm|chunks?)\b/i.test(n)
}

/** Drop the leading "AI triage:" the screen already says, keep the facts. */
function tidyTriageNote(n: string) {
  const stripped = n
    .replace(/^\s*(?:(?:ai|llm)[\s-]*)?triage(?:d)?\s*[:\-–—]?\s*/i, '')
    .trim()
  return stripped || n.trim()
}

export function Dragnet({
  apps,
  status,
  onOpenApps,
}: {
  apps: AppView[]
  status: CoreStatus
  onOpenApps: () => void
}) {
  const { selectedId: selected, setSelectedId: setSelected } = useAppSelection()
  const [report, setReport] = useState<ScanReport | null>(null)
  const [scanning, setScanning] = useState(false)
  const [error, setError] = useState<string | null>(null)
  /** The finding whose patch is open in the dialog. */
  const [fixFor, setFixFor] = useState<Finding | null>(null)
  /** The finding whose details are expanded in the table. */
  const [expanded, setExpanded] = useState<string | null>(null)
  /** Table filters: severity chip plus a free-text filter. */
  const [severityFilter, setSeverityFilter] = useState<'all' | Finding['severity']>('all')
  const [query, setQuery] = useState('')
  /** findingId -> file the core wrote, so a row can say what already happened. */
  const [applied, setApplied] = useState<Record<string, string>>({})
  const [aiOn, setAiOn] = useState(false)
  /** Cloud AI: review the redacted chunks before anything is sent. */
  const [consentOpen, setConsentOpen] = useState(false)
  /** One sentence for screen readers per scan; the visual screen says the rest. */
  const [announcement, setAnnouncement] = useState('')

  const ai = useAIStatus(status)
  /** The app currently on screen, for results that arrive after a switch. */
  const selectedRef = useRef<number | null>(selected)

  useEffect(() => {
    selectedRef.current = selected
  }, [selected])

  // A report and its applied fixes belong to one app; switching app starts clean.
  useEffect(() => {
    setApplied({})
    setFixFor(null)
    setReport(null)
    setConsentOpen(false)
  }, [selected])

  // A previous report for this app survives a screen switch.
  useEffect(() => {
    if (selected === null || status !== 'online') return
    let alive = true
    api
      .report(selected)
      .then((r) => alive && setReport(r))
      .catch(() => alive && setReport(null))
    return () => {
      alive = false
    }
  }, [selected, status])

  async function runScan(opts?: { ai?: boolean; consent?: boolean }) {
    if (selected === null) return
    const appId = selected
    const name = apps.find((a) => a.id === appId)?.name ?? 'the app'
    setScanning(true)
    setError(null)
    setAnnouncement(`Scanning ${name}${opts?.ai ? ' with AI triage' : ''}…`)
    try {
      const next = await api.scan(appId, opts)
      // The user may have picked another app mid-scan; its findings are not this
      // app's and must not be shown as if they were.
      if (appId !== selectedRef.current) {
        setAnnouncement('')
        return
      }
      setReport(next)
      // A fresh report is the truth: a patched finding is only "fixed" if it is
      // gone now, so drop the old notes.
      setApplied({})
      setAnnouncement(
        `Scan finished. ${next.findings.length} ${
          next.findings.length === 1 ? 'finding' : 'findings'
        }. Copyability ${next.score} out of 100.`,
      )
    } catch (e) {
      if (appId !== selectedRef.current) {
        setAnnouncement('')
        return
      }
      const message = (e as Error).message
      setError(message)
      setAnnouncement(`Scan failed: ${message}`)
    } finally {
      setScanning(false)
    }
  }

  /**
   * Every scan entry point goes through here. Cloud AI always shows the consent
   * preview first; local AI (Ollama) sends straight away, because the chunks
   * never leave the machine.
   */
  function startScan() {
    if (selected === null || scanning) return
    if (aiOn && ai.state === 'ready' && ai.ai.configured) {
      if (ai.ai.local) {
        void runScan({ ai: true })
        return
      }
      setConsentOpen(true)
      return
    }
    void runScan()
  }

  function sendWithConsent() {
    setConsentOpen(false)
    void runScan({ ai: true, consent: true })
  }

  function scanWithoutAI() {
    setAiOn(false)
    setConsentOpen(false)
    void runScan()
  }

  function noteApplied(result: ApplyResult, finding: Finding) {
    setApplied((m) => ({ ...m, [finding.id]: result.path || 'the file' }))
  }

  const app = apps.find((a) => a.id === selected)
  const notes = report?.notes ?? []
  const triageLine = notes
    .filter(isTriageNote)
    .map(tidyTriageNote)
    .filter(Boolean)
    .join(' · ')
  const otherNotes = notes.filter((n) => !isTriageNote(n))

  const visibleFindings = (report?.findings ?? [])
    .filter((f) => severityFilter === 'all' || f.severity === severityFilter)
    .filter((f) => {
      const q = query.trim().toLowerCase()
      if (!q) return true
      return (
        categoryLabel[f.category].toLowerCase().includes(q) ||
        shortLocation(f).toLowerCase().includes(q) ||
        f.id.toLowerCase().includes(q)
      )
    })
    .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity))

  return (
    <>
      <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="text-[13px] leading-[1.55] text-ash">
            What your app hands to anyone who opens it: secrets, logic, source maps, prompts.
          </p>
        </div>
        <div className="flex items-start gap-2">
          <AiTriageToggle
            availability={ai}
            enabled={aiOn}
            onChange={setAiOn}
            busy={scanning}
          />
          <Button
            variant="primary"
            onClick={startScan}
            disabled={status !== 'online' || selected === null || scanning}
          >
            {scanning ? 'Scanning…' : 'Scan now'}
          </Button>
        </div>
      </div>

      <p role="status" className="sr-only">
        {announcement}
      </p>

      {apps.length === 0 && (
        <Card className="py-12 text-center">
          <CardTitle className="text-[15px]">Nothing to scan yet</CardTitle>
          <CardBody className="mx-auto mt-2 max-w-[46ch] text-[13px]">
            Add an app first — a live URL for a quick exposure check, or a source folder for the full
            pass.
          </CardBody>
          <Button variant="primary" className="mt-5" onClick={onOpenApps}>
            Add an app
          </Button>
        </Card>
      )}

      {apps.length > 0 && (
        <div className="mb-5 flex flex-wrap gap-2">
          {apps.map((a) => (
            <button
              key={a.id}
              type="button"
              aria-pressed={a.id === selected}
              onClick={() => setSelected(a.id)}
              className={cn(
                'rounded-md border px-3 py-1.5 text-xs',
                a.id === selected
                  ? 'border-gold/50 bg-raised text-ivory'
                  : 'border-seam text-ash hover:text-ivory',
              )}
            >
              {a.name}
              <span className="ml-2 text-ash-dim">{a.isURL ? 'URL' : 'folder'}</span>
            </button>
          ))}
        </div>
      )}

      {error && (
        <div className="mb-5 rounded-md border border-ember/40 bg-basalt px-4 py-3 text-sm text-ember">
          {error}
        </div>
      )}

      {report && (
        <div className="grid gap-5 [animation:fade-in_160ms_ease-out] lg:grid-cols-[240px_1fr]">
          <div className="space-y-2">
            <Card className="h-fit text-center">
              <div className="text-[10px] uppercase tracking-widest text-ash">Copyability</div>
              <div className={cn('mt-2 font-display text-6xl leading-none', report.score < 50 ? 'text-ember' : 'text-ivory')}>
                {report.score}
              </div>
              <div aria-hidden className="mx-auto mt-3 h-1 w-24 overflow-hidden rounded-full bg-raised">
                <div
                  className={cn('h-full rounded-full', report.score < 50 ? 'bg-ember' : 'bg-ash')}
                  style={{ width: `${Math.max(0, Math.min(100, report.score))}%` }}
                />
              </div>
              <div className="mt-2 text-xs text-ash">out of 100 · lower is worse</div>
              <div className="mt-4 space-y-1 text-left text-[11px] text-ash">
                <div className="flex justify-between">
                  <span>Findings</span>
                  <span className="text-ivory">{report.findings.length}</span>
                </div>
                <div className="flex justify-between">
                  <span>Files</span>
                  <span className="text-ivory">{report.files}</span>
                </div>
                <div className="flex justify-between">
                  <span>Took</span>
                  <span className="text-ivory">{Math.round(report.duration / 1e6)} ms</span>
                </div>
                <div className="flex justify-between">
                  <span>Target</span>
                  <span className="font-mono text-[10px] text-ivory">{report.kind}</span>
                </div>
              </div>
              <p className="mt-3 text-[10px] text-ash-dim">Scanned {clock(report.scannedAt)}</p>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="mt-1 h-7 w-full"
                onClick={startScan}
                disabled={status !== 'online' || scanning}
              >
                {scanning ? 'Scanning…' : 'Scan again'}
              </Button>
              {otherNotes.length > 0 && (
                <div className="mt-4 border-t border-seam pt-3 text-left text-[10px] text-ash-dim">
                  {otherNotes.map((n) => (
                    <div key={n} className="mb-1">
                      {n}
                    </div>
                  ))}
                </div>
              )}
            </Card>

            {triageLine && (
              // One line, not the notes dump: what the AI step sent, in the core's
              // own words. The full sentence stays in the DOM for screen readers.
              <p className="truncate text-[11px] leading-snug text-ash" title={triageLine}>
                <span className="text-ash">AI triage · </span>
                {triageLine}
              </p>
            )}
          </div>

          <div className="space-y-3">
            {report.kind === 'url' && report.findings.length > 0 && (
              <p className="text-xs text-ash">
                URL scans read the live page, so there is no file to patch. Copy a fix to take it to
                your code.
              </p>
            )}

            {report.findings.length === 0 ? (
              <Card>
                <CardTitle>Nothing found</CardTitle>
                <CardBody className="mt-1">
                  No secrets, no client-side business logic, no source maps. That is a good result —
                  and an honest one: Dragnet only reports what it can see.
                </CardBody>
              </Card>
            ) : (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap gap-1" role="group" aria-label="Filter by severity">
                    {(['all', ...SEVERITIES] as const).map((sev) => {
                      const count =
                        sev === 'all'
                          ? report.findings.length
                          : report.findings.filter((f) => f.severity === sev).length
                      if (sev !== 'all' && count === 0) return null
                      const active = severityFilter === sev
                      return (
                        <button
                          key={sev}
                          type="button"
                          aria-pressed={active}
                          onClick={() => setSeverityFilter(sev)}
                          className={cn(
                            'btn-fill rounded-full border px-2.5 py-1 text-[10px] uppercase tracking-wide',
                            '[--btn-fill:color-mix(in_oklab,var(--color-gold)_12%,transparent)]',
                            '[--btn-hover-color:var(--color-gold-bright)]',
                            active
                              ? 'border-gold/60 bg-raised text-ivory'
                              : 'border-seam text-ash',
                          )}
                        >
                          {sev}
                          <span className="ml-1.5 font-mono text-[10px] text-ash-dim">{count}</span>
                        </button>
                      )
                    })}
                  </div>
                  <input
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder="Filter findings"
                    aria-label="Filter findings"
                    className="h-8 w-52 rounded-md border border-seam bg-void/60 px-3 text-[12px] text-ivory placeholder:text-ash-dim focus:border-gold/60 focus:outline-none"
                  />
                </div>

                <div
                  key={severityFilter}
                  className="overflow-hidden rounded-lg bg-basalt/70 ring-1 ring-inset ring-white/[0.06] [animation:fade-in_160ms_ease-out]"
                >
                <table className="w-full border-collapse text-[13px]">
                  <caption className="sr-only">Findings, most severe first</caption>
                  <thead>
                    <tr className="border-b border-seam/60 text-left">
                      <th scope="col" className="w-28 px-4 py-2 text-[10px] font-medium uppercase tracking-[0.08em] text-ash-dim">
                        Severity
                      </th>
                      <th scope="col" className="px-4 py-2 text-[10px] font-medium uppercase tracking-[0.08em] text-ash-dim">
                        Finding
                      </th>
                      <th scope="col" className="px-4 py-2 text-[10px] font-medium uppercase tracking-[0.08em] text-ash-dim">
                        Location
                      </th>
                      <th scope="col" className="w-10 px-4 py-2">
                        <span className="sr-only">Details</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleFindings.map((f) => {
                        const open = expanded === f.id
                        return (
                          <Fragment key={f.id}>
                            <tr className="border-b border-seam/30 last:border-0 hover:bg-raised/40">
                              <td className="relative px-4 py-2.5">
                                <span
                                  aria-hidden
                                  className={cn('absolute left-0 top-0 h-full w-0.5', severityRail[f.severity])}
                                />
                                <span
                                  className={cn(
                                    'rounded-full border px-2 py-0.5 text-[10px] uppercase tracking-wide',
                                    severityTone[f.severity],
                                  )}
                                >
                                  {f.severity}
                                </span>
                              </td>
                              <td className="px-4 py-2.5 text-ivory">{categoryLabel[f.category]}</td>
                              <td
                                className="max-w-[38ch] truncate px-4 py-2.5 font-mono text-[11px] text-ash"
                                title={shortLocation(f)}
                              >
                                {shortLocation(f)}
                              </td>
                              <td className="px-4 py-2.5 text-right">
                                <button
                                  type="button"
                                  aria-expanded={open}
                                  aria-controls={`finding-${f.id}`}
                                  onClick={() => setExpanded(open ? null : f.id)}
                                  className="rounded p-1 text-ash transition-colors hover:text-ivory focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
                                >
                                  <ChevronDown
                                    aria-hidden
                                    className={cn('size-4 transition-transform', open && 'rotate-180')}
                                    strokeWidth={1.5}
                                  />
                                  <span className="sr-only">
                                    {open ? 'Hide' : 'Show'} details for {categoryLabel[f.category]}
                                  </span>
                                </button>
                              </td>
                            </tr>
                            {open && (
                              <tr id={`finding-${f.id}`} className="border-b border-seam/30 bg-void/40 [animation:fade-rise_140ms_cubic-bezier(0.23,1,0.32,1)]">
                                <td colSpan={4} className="px-4 py-4">
                                  <p className="overflow-hidden rounded bg-void/60 px-3 py-2 font-mono text-[11px] text-ivory/90">
                                    {f.evidence}
                                  </p>
                                  <p className="mt-3 text-ash">{f.why}</p>
                                  <p className="mt-2 text-ivory">
                                    <span className="text-ash">Fix: </span>
                                    {f.fix}
                                  </p>
                                  {report.kind === 'url' ? (
                                    <div className="mt-3">
                                      <CopyFixButton finding={f} />
                                    </div>
                                  ) : (
                                    f.autofix && (
                                      <div className="mt-3 flex flex-wrap items-center gap-3">
                                        <Badge tone="gold">autofix available</Badge>
                                        <Button
                                          type="button"
                                          variant="secondary"
                                          size="sm"
                                          onClick={() => setFixFor(f)}
                                        >
                                          Fix…
                                          <span className="sr-only">
                                            {' '}
                                            — {categoryLabel[f.category]}
                                          </span>
                                        </Button>
                                        {applied[f.id] && (
                                          <span className="text-[11px] text-verdigris">
                                            patched <span className="font-mono">{applied[f.id]}</span>{' '}
                                            · scan again to verify
                                          </span>
                                        )}
                                      </div>
                                    )
                                  )}
                                </td>
                              </tr>
                            )}
                          </Fragment>
                        )
                      })}
                    {visibleFindings.length === 0 && (
                      <tr>
                        <td colSpan={4} className="px-4 py-6 text-center text-[13px] text-ash-dim">
                          No findings match this filter.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {!report && apps.length > 0 && (
        <p className="text-sm text-ash">
          Pick an app and run a scan. URL scans read only the page and its scripts; folder scans read
          your source and respect <code className="font-mono text-ivory">.gitignore</code>.
        </p>
      )}

      {app && !report && scanning && <p className="mt-4 text-sm text-ash">Scanning {app.name}…</p>}

      {selected !== null && (
        <FixDialog
          // Remount per finding so a previous patch never flashes in the new one.
          key={fixFor?.id ?? 'none'}
          open={fixFor !== null}
          onOpenChange={(open) => {
            if (!open) setFixFor(null)
          }}
          appId={selected}
          finding={fixFor}
          onApplied={noteApplied}
          onScanAgain={() => {
            setFixFor(null)
            startScan()
          }}
        />
      )}

      {selected !== null && (
        <ConsentDialog
          open={consentOpen}
          onOpenChange={setConsentOpen}
          appId={selected}
          appName={app?.name ?? 'this app'}
          provider={ai.state === 'ready' ? ai.ai.provider : ''}
          model={ai.state === 'ready' ? ai.ai.model : ''}
          onSend={sendWithConsent}
          onScanWithoutAI={scanWithoutAI}
        />
      )}
    </>
  )
}

/**
 * URL findings have nothing to patch, so the fix text is guidance. Copy it with
 * its location and confirm briefly, without implying any file changed.
 */
function CopyFixButton({ finding }: { finding: Finding }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  const timer = useRef<number | undefined>(undefined)

  useEffect(
    () => () => {
      if (timer.current) window.clearTimeout(timer.current)
    },
    [],
  )

  async function copy() {
    const ok = await copyText(`${finding.fix}\n\n${shortLocation(finding)}`)
    if (timer.current) window.clearTimeout(timer.current)
    setState(ok ? 'copied' : 'failed')
    timer.current = window.setTimeout(() => setState('idle'), 3000)
  }

  return (
    <div className="flex flex-wrap items-center gap-3">
      <Button
        type="button"
        variant="secondary"
        size="sm"
        className="border-gold/40 text-gold hover:bg-raised hover:text-gold-bright"
        onClick={() => void copy()}
      >
        Copy fix
        <span className="sr-only"> — {categoryLabel[finding.category]}</span>
      </Button>
      <span
        role="status"
        aria-live="polite"
        className={cn('text-[11px]', state === 'failed' ? 'text-ember' : 'text-verdigris')}
      >
        {state === 'copied'
          ? 'Copied'
          : state === 'failed'
            ? 'Copy failed — select the fix text and copy it yourself.'
            : ''}
      </span>
    </div>
  )
}
