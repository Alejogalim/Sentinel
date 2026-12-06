import { useEffect, useRef, useState } from 'react'
import { api, type ApplyResult, type Consent, type Finding, type ScanReport } from '../lib/api'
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
import { copyabilityBand, copyabilityOf } from '../lib/score'
import {
  SEVERITIES,
  categoryLabel,
  countTotals,
  filterGroups,
  type FindingCounts,
  groupFindings,
  shortLocation,
} from '../lib/findings'
import { useAppSelection } from '../lib/appSelection'

const severityTone: Record<Finding['severity'], string> = {
  critical: 'text-ember border-ember/40',
  high: 'text-ember border-ember/30',
  medium: 'text-gold border-gold/30',
  low: 'text-ash border-seam',
}

/** The word is the state; the colour only reinforces it. */
const severityLabel: Record<Finding['severity'], string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
}

const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const

function scoreTone(score: number) {
  if (score >= 80) return 'text-verdigris'
  if (score >= 50) return 'text-gold'
  return 'text-ember'
}

const severityRail: Record<Finding['severity'], string> = {
  critical: 'bg-ember',
  high: 'bg-ember/70',
  medium: 'bg-ash/40',
  low: 'bg-seam',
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
  /** The cloud preview awaiting approval before any chunk leaves the machine. */
  const [consent, setConsent] = useState<Consent | null>(null)
  const [consentOpen, setConsentOpen] = useState(false)
  /** The finding whose patch is open in the dialog. */
  const [fixFor, setFixFor] = useState<Finding | null>(null)
  /** The button that opened the dialog, so focus returns there when it closes. */
  const fixTrigger = useRef<HTMLButtonElement | null>(null)
  /** findingId -> where the patch went, so a card can say what already happened. */
  const [applied, setApplied] = useState<Record<string, string>>({})
  const [aiOn, setAiOn] = useState(false)
  /** Offers the rules-only scan after a 409 or after the user declines consent. */
  const [rulesOnly, setRulesOnly] = useState(false)
  /** True while acceptConsent runs, so closing the dialog is not read as a decline. */
  const consentAccepted = useRef(false)
  /** One sentence for screen readers per scan; the visual screen says the rest. */
  const [announcement, setAnnouncement] = useState('')

  const ai = useAIStatus(status)
  /** The app currently on screen, for results that arrive after a switch. */
  const selectedRef = useRef<number | null>(selected)

  useEffect(() => {
    if (selected === null && apps.length > 0) setSelected(apps[0].id)
  }, [apps, selected])

  // The ref lets a scan that finishes after a switch know it is stale.
  useEffect(() => {
    selectedRef.current = selected
  }, [selected])

  // A report, its applied fixes and a pending preview belong to one app;
  // switching app starts clean rather than approving another app's code.
  useEffect(() => {
    setApplied({})
    setFixFor(null)
    setConsent(null)
    setReport(null)
    setConsentOpen(false)
    setRulesOnly(false)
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
    setRulesOnly(false)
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
        }. Copyability ${copyabilityOf(next.score)} out of 100 — higher is easier to clone.`,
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
   * Every scan entry point goes through here. With triage off the scan is the
   * rules-only path it always was; with it on a local model needs no preview, and
   * a cloud one does — the scan waits for the user to approve the exact redacted
   * chunks the core would send.
   */
  async function startScan() {
    if (selected === null || scanning) return
    setRulesOnly(false)
    consentAccepted.current = false
    if (!aiOn || ai.state !== 'ready' || !ai.ai.configured) {
      await runScan()
      return
    }
    if (ai.ai.local) {
      await runScan({ ai: true })
      return
    }
    setScanning(true)
    setError(null)
    try {
      const preview = await api.consent(selected)
      setConsent(preview)
      setConsentOpen(true)
    } catch (e) {
      // 409 is the core saying there is no provider to preview for: the scan
      // would be rules-only, so say that instead of opening a hollow dialog.
      const err = e as { status?: number; message?: string }
      setRulesOnly(err.status === 409)
      setError(
        err.status === 409
          ? `${err.message ?? 'No AI provider configured'} — set SENTINEL_AI_PROVIDER=ollama or SENTINEL_AI_KEY, or scan without AI triage.`
          : err.message || 'The scan did not run.',
      )
      setConsent(null)
      setConsentOpen(false)
    } finally {
      setScanning(false)
    }
  }

  async function acceptConsent() {
    consentAccepted.current = true
    setConsentOpen(false)
    await runScan({ ai: true, consent: true })
  }

  /** Not now / Esc / overlay close: the user declined, so offer the rules-only scan. */
  function changeConsentOpen(open: boolean) {
    setConsentOpen(open)
    if (open) return
    if (!consentAccepted.current) setRulesOnly(true)
    consentAccepted.current = false
  }

  function noteApplied(result: ApplyResult, finding: Finding) {
    const where = result.path || 'the file'
    setApplied((m) => ({
      ...m,
      [finding.id]: result.branch ? `${where} on ${result.branch}` : where,
    }))
  }

  const app = apps.find((a) => a.id === selected)
  const notes = report?.notes ?? []
  const triageLine = notes
    .filter(isTriageNote)
    .map(tidyTriageNote)
    .filter(Boolean)
    .join(' · ')
  const otherNotes = notes.filter((n) => !isTriageNote(n))
  const copyability = report ? copyabilityOf(report.score) : 0
  const band = copyabilityBand(copyability)

  const grouped = useMemo(() => groupFindings(report?.findings ?? []), [report])
  const totals = useMemo(() => countTotals(grouped), [grouped])
  const filtering = severityFilter !== 'all' || query.trim() !== ''
  const visibleGroups = useMemo(
    () => filterGroups(grouped, severityFilter, query),
    [grouped, severityFilter, query],
  )
  const matched = visibleGroups.reduce((n, g) => n + g.findings.length, 0)
  const autofixCount = report?.findings.filter((f) => f.autofix).length ?? 0

  useEffect(
    () => () => {
      if (closeTimer.current) window.clearTimeout(closeTimer.current)
    },
    [],
  )

  function toggleFinding(f: Finding) {
    if (closeTimer.current) {
      window.clearTimeout(closeTimer.current)
      closeTimer.current = undefined
    }
    // Clicking again mid-close reopens instead of restarting the close.
    if (closing === f.id) {
      setClosing(null)
      setExpanded(f.id)
      return
    }
    if (expanded === f.id) {
      setClosing(f.id)
      // Fallback only: the animation's own end event unmounts the row, so a
      // slow frame can never cut the slide short.
      closeTimer.current = window.setTimeout(() => {
        setExpanded(null)
        setClosing(null)
        closeTimer.current = undefined
      }, 400)
      return
    }
    setClosing(null)
    setExpanded(f.id)
  }

  // A fresh scan opens only the categories that contain something critical.
  const scannedAt = report?.scannedAt
  useEffect(() => {
    if (!report) return
    const fresh = groupFindings(report.findings)
    setOpenGroups(new Set(fresh.filter((g) => g.counts.critical > 0).map((g) => g.category)))
    setShowAll(new Set())
    setExpanded(null)
    setClosing(null)
    if (closeTimer.current) window.clearTimeout(closeTimer.current)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scannedAt])

  // Filtering reveals every match; clearing it returns to the default state
  // (only categories with a critical finding open) rather than leaving all open.
  const wasFiltering = useRef(false)
  useEffect(() => {
    if (filtering) {
      wasFiltering.current = true
      setOpenGroups(new Set(grouped.map((g) => g.category)))
      return
    }
    if (wasFiltering.current) {
      wasFiltering.current = false
      setOpenGroups(new Set(grouped.filter((g) => g.counts.critical > 0).map((g) => g.category)))
    }
  }, [filtering, grouped])

  function toggleGroup(category: Finding['category']) {
    setOpenGroups((prev) => {
      const next = new Set(prev)
      if (next.has(category)) next.delete(category)
      else next.add(category)
      return next
    })
  }

  function revealGroup(category: Finding['category']) {
    setOpenGroups((prev) => new Set(prev).add(category))
    document.getElementById(`h-${category}`)?.scrollIntoView({ block: 'start', behavior: 'smooth' })
  }

  function clearFilters() {
    setSeverityFilter('all')
    setQuery('')
  }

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
            onClick={() => void startScan()}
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
        <Card className="py-10 text-center">
          <CardTitle className="text-base">Nothing to scan yet</CardTitle>
          <CardBody className="mx-auto mt-2 max-w-md">
            Add an app on the Apps screen first — a link for a quick exposure check, or a source
            folder for the full pass.
          </CardBody>
          <Button variant="primary" className="mt-5" onClick={onOpenApps}>
            Add an app
          </Button>
        </Card>
      )}

      {apps.length > 0 && (
        <div className="mb-5 flex flex-wrap gap-2" role="group" aria-label="App to scan">
          {apps.map((a) => (
            <button
              key={a.id}
              type="button"
              aria-pressed={a.id === selected}
              aria-label={`${a.name}, ${a.root ? 'folder' : 'link'}`}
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
              <span className="ml-2 text-ash">
                {a.url && a.root ? 'link + folder' : a.url ? 'link' : 'folder'}
              </span>
            </button>
          ))}
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="mb-5 rounded-md border border-ember/40 bg-basalt px-4 py-3 text-sm text-ember"
        >
          <p className="font-medium">The scan did not run.</p>
          <p className="mt-1 break-words">{error}</p>
          <p className="mt-1 text-xs text-ash">
            Nothing was uploaded. Check that the core is running, that the app still exists, then
            scan again.
          </p>
        </div>
      )}

      {rulesOnly && (
        <div className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-md border border-seam bg-basalt px-4 py-3">
          <p className="text-sm text-ash">
            The rules-only scan finds every leak Dragnet can see without a model. Nothing leaves
            this machine.
          </p>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => void runScan()}
            disabled={scanning}
          >
            Scan without AI
          </Button>
        </div>
      )}

      {report && (
        <div className="grid gap-5 [animation:fade-in_160ms_ease-out] lg:grid-cols-[240px_1fr]">
          <div className="space-y-2">
            <Card className="h-fit text-center">
              <h2 className="text-[10px] uppercase tracking-widest text-ash">Copyability</h2>
              <div className={cn('font-display text-6xl leading-none mt-2', scoreTone(report.score))}>
                {report.score}
              </div>
              <p className="mt-2 text-[11px] leading-snug text-ash">
                How easily someone else could copy this app from what it hands out, out of 100.
                Lower is worse.
              </p>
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
                <div className="mt-4 border-t border-seam pt-3 text-left text-[10px] text-ash">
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
                Link scans read the live page, so there is no file to patch. Copy a fix to take it to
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
              SEVERITIES.filter((sev) => report.findings.some((f) => f.severity === sev)).map((sev) => {
                const inGroup = report.findings.filter((f) => f.severity === sev)
                return (
                <section key={sev} aria-labelledby={`sev-${sev}`}>
                  <h2
                    id={`sev-${sev}`}
                    className="mb-2 mt-1 text-[11px] uppercase tracking-widest text-ash"
                  >
                    {severityLabel[sev]} · {inGroup.length}{' '}
                    {inGroup.length === 1 ? 'finding' : 'findings'}
                  </h2>
                  <div className="space-y-3">
                    {inGroup.map((f) => (
                <Card key={f.id}>
                  <CardHeader>
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className={cn('rounded-full border px-2 py-0.5 text-[10px] uppercase tracking-wide', severityTone[f.severity])}>
                          {severityLabel[f.severity]}
                        </span>
                        <h3 className="text-sm font-semibold tracking-wide text-ivory">
                          {categoryLabel[f.category]}
                        </h3>
                      </div>
                      <p className="mt-1 truncate font-mono text-[11px] text-ash" title={shortLocation(f)}>
                        {shortLocation(f)}
                      </p>
                    </div>
                    <span className="text-[10px] text-ash">{f.id}</span>
                  </CardHeader>
                  <CardBody>
                    <p className="rounded bg-void/60 px-3 py-2 font-mono text-[11px] text-ivory/90 overflow-hidden">
                      {f.evidence}
                    </p>
                    <p className="mt-3">{f.why}</p>
                    <p className="mt-2 text-ivory">
                      <span className="text-ash">Fix: </span>
                      {f.fix}
                    </p>
                    {report.kind === 'url' ? (
                      // No files on the other side of a URL scan, so the fix is
                      // guidance to copy — never a claim that something was patched.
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
                            className="border-gold/40 text-gold hover:bg-raised hover:text-gold-bright"
                            onClick={(e) => {
                              fixTrigger.current = e.currentTarget
                              setFixFor(f)
                            }}
                          >
                            Fix…
                            <span className="sr-only"> — {categoryLabel[f.category]}</span>
                          </Button>
                          {applied[f.id] && (
                            <span className="text-[11px] text-verdigris">
                              patched <span className="font-mono">{applied[f.id]}</span> · scan again
                              to verify
                            </span>
                            <span className="text-[11px] text-ash">{sev}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                    <div className="flex items-center gap-2 text-[11px]">
                      <button
                        type="button"
                        onClick={() => setOpenGroups(new Set(grouped.map((g) => g.category)))}
                        className="rounded px-1 text-ash transition-colors hover:text-ivory"
                      >
                        Expand all
                      </button>
                      <span aria-hidden className="text-ash-dim">
                        ·
                      </span>
                      <button
                        type="button"
                        onClick={() => setOpenGroups(new Set())}
                        className="rounded px-1 text-ash transition-colors hover:text-ivory"
                      >
                        Collapse all
                      </button>
                    </div>
                  </div>

                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {grouped.map((g) => (
                      <button
                        key={g.category}
                        type="button"
                        onClick={() => revealGroup(g.category)}
                        className="btn-fill rounded-full border border-seam px-2.5 py-1 text-[10px] text-ash [--btn-fill:color-mix(in_oklab,var(--color-gold)_12%,transparent)] [--btn-hover-color:var(--color-gold-bright)]"
                      >
                        {g.label}
                        <span className="ml-1.5 font-mono text-[10px] text-ash-dim">{g.counts.total}</span>
                        {g.counts.critical > 0 && (
                          <span className="ml-1.5 text-ember">{g.counts.critical} crit</span>
                        )}
                      </button>
                    ))}
                  </div>
                </section>
                )
              })
            )}
          </div>
        </div>
      )}

      {!report && apps.length > 0 && (
        <p className="text-sm text-ash">
          Pick an app and run a scan. URL scans read only the page, its scripts and its stylesheets;
          folder scans read your source and respect <code className="font-mono text-ivory">.gitignore</code>.
          {aiOn &&
            ' AI triage is on: a local model runs in place, a cloud one asks you to approve the redacted chunks first.'}
        </p>
      )}

      {app && !report && scanning && <p className="mt-4 text-sm text-ash">Scanning {app.name}…</p>}

      {selected !== null && (
        <FixDialog
          // Remount per finding so a previous patch never flashes in the new one.
          key={fixFor?.id ?? 'none'}
          open={fixFor !== null}
          onOpenChange={(open) => {
            if (!open) {
              setFixFor(null)
              // The dialog remounts per finding, so Radix cannot hand focus back
              // to its trigger; put the keyboard user back on the button they used.
              window.requestAnimationFrame(() => fixTrigger.current?.focus())
            }
          }}
          appId={selected}
          finding={fixFor}
          // A patch needs files: any app with a source folder has them, whether
          // or not it also has a live address.
          canBranch={Boolean(app?.root)}
          onApplied={noteApplied}
          onScanAgain={() => {
            setFixFor(null)
            startScan()
          }}
        />
      )}

      <ConsentDialog
        open={consentOpen}
        onOpenChange={changeConsentOpen}
        consent={consent}
        appName={app?.name ?? 'this app'}
        onAccept={() => void acceptConsent()}
        busy={scanning}
      />
    </>
  )
}

/** A tiny severity distribution bar for a group header. */
function Pips({ counts }: { counts: FindingCounts }) {
  const total = counts.total || 1
  return (
    <span aria-hidden className="hidden h-1.5 w-20 overflow-hidden rounded-full bg-raised sm:flex">
      {SEVERITIES.map((sev) =>
        counts[sev] > 0 ? (
          <span
            key={sev}
            className={cn('h-full', severityRail[sev])}
            style={{ flexGrow: counts[sev] / total }}
          />
        ) : null,
      )}
    </span>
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
