import { Fragment, useEffect, useMemo, useRef, useState } from 'react'
import { api, type ApplyResult, type Consent, type Finding, type ScanReport } from '../lib/api'
import type { AppView } from '../lib/useApps'
import { ChevronDown } from 'lucide-react'
import { AiTriageToggle } from '../components/AiTriageToggle'
import { ConsentDialog } from '../components/ConsentDialog'
import { FixDialog } from '../components/FixDialog'
import { Badge } from '../components/ui/badge'
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from '../components/ui/dialog'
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
  critical: 'bg-ember text-void border-ember',
  high: 'border-ember/70 text-ember',
  medium: 'border-amber/50 text-amber',
  low: 'border-seam text-ash',
}

const severityText: Record<Finding['severity'], string> = {
  critical: 'text-ember',
  high: 'text-ember',
  medium: 'text-amber',
  low: 'text-ash',
}

const severityRail: Record<Finding['severity'], string> = {
  critical: 'bg-ember',
  high: 'bg-ember/70',
  medium: 'bg-amber',
  low: 'bg-ash/50',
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
  /** The button that opened the dialog, so focus returns there when it closes. */
  const fixTrigger = useRef<HTMLButtonElement | null>(null)
  /** The finding whose details are expanded in the table. */
  const [expanded, setExpanded] = useState<string | null>(null)
  /** The finding whose panel is sliding shut; it unmounts when the slide ends. */
  const [closing, setClosing] = useState<string | null>(null)
  const closeTimer = useRef<number | undefined>(undefined)
  /** Table filters: severity chip plus a free-text filter. */
  const [severityFilter, setSeverityFilter] = useState<'all' | Finding['severity']>('all')
  const [query, setQuery] = useState('')
  const [openGroups, setOpenGroups] = useState<Set<Finding['category']>>(new Set())
  const [showAll, setShowAll] = useState<Set<Finding['category']>>(new Set())
  /** findingId -> file the core wrote, so a row can say what already happened. */
  const [applied, setApplied] = useState<Record<string, string>>({})
  const [aiOn, setAiOn] = useState(false)
  /** Cloud AI: review the redacted chunks before anything is sent. */
  const [consentOpen, setConsentOpen] = useState(false)
  /** The cloud preview awaiting approval before any chunk leaves the machine. */
  const [consent, setConsent] = useState<Consent | null>(null)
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
        <div className="mb-5 flex flex-wrap items-center justify-between gap-3 border bg-transparent px-6 py-3">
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
              <div className="text-[10px] uppercase tracking-widest text-ash">Copyability</div>
              <div className={cn('mt-2 font-display text-6xl leading-none', band.tone)}>
                {copyability}
              </div>
              <div className="mt-2 text-[11px] text-ash">
                {band.label} · higher is easier to clone
              </div>
              <div aria-hidden className="mt-3 h-1 w-full overflow-hidden bg-raised">
                <div
                  className={cn('h-full', band.bar)}
                  style={{ width: `${copyability}%` }}
                />
              </div>
              <div className="mt-1 flex justify-between font-mono text-[10px] text-ash-dim">
                <span>0</span>
                <span>100</span>
              </div>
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
                variant="primary"
                size="sm"
                className="mt-3 w-full"
                onClick={startScan}
                disabled={status !== 'online' || scanning}
              >
                {scanning ? 'Scanning…' : 'Scan again'}
              </Button>
              {otherNotes.length > 0 && (
                <div className="mt-4 pt-3 text-left text-[10px] text-ash-dim">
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
              <div className="space-y-4">
                <section className="border bg-transparent">
                  <div className="flex flex-wrap items-center justify-between gap-3 px-6 py-3">
                    <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
                      <p className="text-[13px] text-ivory">
                        {totals.total} findings · {grouped.length}{' '}
                        {grouped.length === 1 ? 'category' : 'categories'}
                        {autofixCount > 0 && ` · ${autofixCount} autofixable`}
                      </p>
                      <ul className="flex flex-wrap gap-3" aria-label="Findings by severity">
                        {SEVERITIES.filter((s) => totals[s] > 0).map((sev) => (
                          <li key={sev} className="flex items-baseline gap-1">
                            <span className={cn('font-mono text-[12px]', severityText[sev])}>
                              {totals[sev]}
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

                  <div className="flex flex-wrap gap-1.5 border-t px-6 py-2">
                    {grouped.map((g) => (
                      <button
                        key={g.category}
                        type="button"
                        onClick={() => revealGroup(g.category)}
                        className="border border-seam px-2 py-1 text-[10px] text-ash transition-colors hover:border-gold/50 hover:text-ivory"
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

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap gap-1" role="group" aria-label="Filter by severity">
                    {(['all', ...SEVERITIES] as const).map((sev) => {
                      const count = sev === 'all' ? totals.total : totals[sev]
                      if (sev !== 'all' && count === 0) return null
                      const active = severityFilter === sev
                      return (
                        <button
                          key={sev}
                          type="button"
                          aria-pressed={active}
                          onClick={() => setSeverityFilter(sev)}
                          className={cn(
                            'btn-fill border px-2 py-1 text-[10px] uppercase tracking-[0.08em]',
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
                  <div className="flex items-center gap-3">
                    {filtering && (
                      <span role="status" className="text-[11px] text-ash-dim">
                        Showing {matched} of {totals.total}
                      </span>
                    )}
                    <input
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                      placeholder="Filter findings"
                      aria-label="Filter findings"
                      className="h-8 w-52 border border-seam bg-transparent px-3 text-[12px] text-ivory placeholder:text-ash-dim focus-visible:border-gold/60 focus-visible:outline-none"
                    />
                  </div>
                </div>

                {visibleGroups.length === 0 ? (
                  <Card className="py-10 text-center">
                    <p className="text-[13px] text-ash">No findings match this filter.</p>
                    <Button variant="secondary" size="sm" className="mt-3" onClick={clearFilters}>
                      Clear filters
                    </Button>
                  </Card>
                ) : (
                  <div className="space-y-3">
                    {visibleGroups.map((g) => {
                      const open = openGroups.has(g.category)
                      const rows =
                        filtering || showAll.has(g.category)
                          ? g.findings
                          : g.findings.slice(0, 8)
                      return (
                        <section
                          key={g.category}
                          aria-labelledby={`h-${g.category}`}
                          className="overflow-hidden border bg-transparent"
                        >
                          <h3 id={`h-${g.category}`} className="m-0">
                            <button
                              type="button"
                              aria-expanded={open}
                              aria-controls={`rows-${g.category}`}
                              onClick={() => toggleGroup(g.category)}
                              className="flex w-full items-center gap-3 px-6 py-3 text-left transition-colors hover:bg-raised/40"
                            >
                              <ChevronDown
                                aria-hidden
                                className={cn(
                                  'size-4 shrink-0 text-ash transition-transform',
                                  open && 'rotate-180',
                                )}
                                strokeWidth={1.5}
                              />
                              <span className="text-[13px] text-ivory">{g.label}</span>
                              <Pips counts={g.counts} />
                              <span className="w-8 text-right font-mono text-[11px] tabular-nums text-ash">
                                {filtering ? g.findings.length : g.counts.total}
                              </span>
                              <span className="sr-only">
                                {g.counts.critical} critical, {g.counts.high} high, {g.counts.medium}{' '}
                                medium, {g.counts.low} low
                              </span>
                            </button>
                          </h3>

                          <div
                            id={`rows-${g.category}`}
                            inert={!open}
                            className={cn(
                              'grid overflow-hidden transition-[grid-template-rows] duration-200 ease-[cubic-bezier(0.23,1,0.32,1)]',
                              open ? 'grid-rows-[1fr]' : 'grid-rows-[0fr]',
                            )}
                          >
                            <div className="min-h-0">
                            <table className="w-full border-collapse text-[13px]">
                              <caption className="sr-only">
                                {g.label}: {g.findings.length} findings
                              </caption>
                              <thead>
                                <tr className="border-y border-seam/60 text-left">
                                  <th scope="col" className="w-28 px-6 py-2 text-[10px] font-medium uppercase tracking-[0.08em] text-ash-dim">
                                    Severity
                                  </th>
                                  <th scope="col" className="px-6 py-2 text-[10px] font-medium uppercase tracking-[0.08em] text-ash-dim">
                                    Evidence
                                  </th>
                                  <th scope="col" className="px-6 py-2 text-[10px] font-medium uppercase tracking-[0.08em] text-ash-dim">
                                    Location
                                  </th>
                                  <th scope="col" className="w-12 px-6 py-2">
                                    <span className="sr-only">Details</span>
                                  </th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-seam/30">
                                {rows.map((f) => {
                                  const isOpen = expanded === f.id && closing !== f.id
                                  const showDetail = isOpen || closing === f.id
                                  return (
                                    <Fragment key={f.id}>
                                      <tr
                                        className="cursor-pointer hover:bg-raised/40"
                                        onClick={() => {
                                          // Let people select evidence text without toggling.
                                          if (window.getSelection()?.toString()) return
                                          toggleFinding(f)
                                        }}
                                      >
                                        <td className="relative px-6 py-2.5">
                                          <span
                                            aria-hidden
                                            className={cn(
                                              'absolute left-0 top-0 h-full w-0.5',
                                              severityRail[f.severity],
                                            )}
                                          />
                                          <span
                                            className={cn(
                                              'text-[10px] uppercase tracking-[0.08em]',
                                              severityText[f.severity],
                                            )}
                                          >
                                            {f.severity}
                                          </span>
                                        </td>
                                        <td
                                          className="max-w-[46ch] truncate px-6 py-2.5 font-mono text-[11px] text-ivory"
                                          title={f.evidence}
                                        >
                                          {f.evidence}
                                        </td>
                                        <td
                                          className="max-w-[38ch] truncate px-6 py-2.5 font-mono text-[11px] text-ash"
                                          title={shortLocation(f)}
                                        >
                                          {shortLocation(f)}
                                        </td>
                                        <td className="px-6 py-1.5 text-right">
                                          <button
                                            type="button"
                                            aria-expanded={isOpen}
                                            aria-controls={`finding-${f.id}`}
                                            className="rounded p-1 text-ash transition-colors hover:text-ivory focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
                                          >
                                            <ChevronDown
                                              aria-hidden
                                              className={cn(
                                                'size-4 transition-transform',
                                                isOpen && 'rotate-180',
                                              )}
                                              strokeWidth={1.5}
                                            />
                                            <span className="sr-only">
                                              {isOpen ? 'Hide' : 'Show'} details for {shortLocation(f)}
                                            </span>
                                          </button>
                                        </td>
                                      </tr>
                                      {showDetail && (
                                        <tr id={`finding-${f.id}`} className="bg-void/40">
                                          <td colSpan={4} className="p-0">
                                            <div
                                              onAnimationEnd={() => {
                                                if (closing !== f.id) return
                                                if (closeTimer.current) {
                                                  window.clearTimeout(closeTimer.current)
                                                  closeTimer.current = undefined
                                                }
                                                setExpanded(null)
                                                setClosing(null)
                                              }}
                                              className={cn(
                                                'grid grid-rows-[1fr] overflow-hidden',
                                                isOpen
                                                  ? '[animation:detail-open_170ms_cubic-bezier(0.23,1,0.32,1)]'
                                                  : '[animation:detail-close_160ms_cubic-bezier(0.45,0,0.9,1)_forwards]',
                                              )}
                                            >
                                              <div className="min-h-0">
                                                <div className="px-4 py-4">
                                            <p className="overflow-hidden rounded bg-void/60 px-3 py-2 font-mono text-[11px] text-ivory/90">
                                              {f.evidence}
                                            </p>
                                            <div className="mt-3 grid gap-4 rounded-md bg-void/40 p-4 md:grid-cols-2">
                                              <div className="relative pl-4">
                                                <span
                                                  aria-hidden
                                                  className="absolute left-0 top-0 h-full w-0.5 rounded-full bg-amber/80"
                                                />
                                                <div className="text-[10px] uppercase tracking-[0.08em] text-amber">
                                                  Why it matters
                                                </div>
                                                <p className="mt-1 text-[13px] leading-[1.55] text-ivory">
                                                  {f.why}
                                                </p>
                                              </div>
                                              <div className="relative pl-4">
                                                <span
                                                  aria-hidden
                                                  className="absolute left-0 top-0 h-full w-0.5 rounded-full bg-verdigris"
                                                />
                                                <div className="text-[10px] uppercase tracking-[0.08em] text-verdigris">
                                                  Fix
                                                </div>
                                                <p className="mt-1 text-[13px] leading-[1.55] text-ivory">
                                                  {f.fix}
                                                </p>
                                              </div>
                                            </div>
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
                                                    onClick={(e) => {
                                                      fixTrigger.current = e.currentTarget
                                                      setFixFor(f)
                                                    }}
                                                  >
                                                    Fix…
                                                    <span className="sr-only">
                                                      {' '}
                                                      — {shortLocation(f)}
                                                    </span>
                                                  </Button>
                                                  {applied[f.id] && (
                                                    <span className="text-[11px] text-verdigris">
                                                      patched{' '}
                                                      <span className="font-mono">{applied[f.id]}</span>{' '}
                                                      · scan again to verify
                                                    </span>
                                                  )}
                                                </div>
                                              )
                                            )}
                                                </div>
                                              </div>
                                            </div>
                                          </td>
                                        </tr>
                                      )}
                                    </Fragment>
                                  )
                                })}
                                {!filtering && g.findings.length > 8 && (
                                  <tr>
                                    <td colSpan={4} className="px-4 py-2">
                                      <button
                                        type="button"
                                        onClick={() =>
                                          setShowAll((prev) => {
                                            const next = new Set(prev)
                                            if (next.has(g.category)) next.delete(g.category)
                                            else next.add(g.category)
                                            return next
                                          })
                                        }
                                        className="rounded text-[11px] text-gold transition-colors hover:text-gold-bright focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
                                      >
                                        {showAll.has(g.category)
                                          ? 'Show fewer'
                                          : `Show all ${g.findings.length}`}
                                      </button>
                                    </td>
                                  </tr>
                                )}
                              </tbody>
                            </table>
                            </div>
                          </div>
                        </section>
                      )
                    })}
                  </div>
                )}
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
            void startScan()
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
    <span aria-hidden className="ml-auto hidden h-1 w-28 bg-raised sm:flex">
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
/**
 * URL findings have nothing to patch, so the fix is guidance. Opening it shows
 * the code Dragnet read and the exact text that goes to the clipboard; copying
 * happens only from inside the panel, so nobody copies blind.
 */
function CopyFixButton({ finding }: { finding: Finding }) {
  const [open, setOpen] = useState(false)
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  const timer = useRef<number | undefined>(undefined)
  const where = shortLocation(finding)
  const copied = `${finding.fix}\n\n${where}`

  useEffect(
    () => () => {
      if (timer.current) window.clearTimeout(timer.current)
    },
    [],
  )

  async function copy() {
    const ok = await copyText(copied)
    if (timer.current) window.clearTimeout(timer.current)
    setState(ok ? 'copied' : 'failed')
    timer.current = window.setTimeout(() => setState('idle'), 4000)
  }

  return (
    <>
      <Button
        type="button"
        variant="secondary"
        size="sm"
        className="border-gold/40 text-gold hover:bg-raised hover:text-gold-bright"
        onClick={() => {
          setState('idle')
          setOpen(true)
        }}
      >
        Copy fix
        <span className="sr-only"> — {categoryLabel[finding.category]}</span>
      </Button>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent
          aria-describedby={`copy-fix-${finding.id}`}
          className="max-h-[min(680px,calc(100vh-3rem))] w-[min(680px,calc(100vw-2rem))] overflow-y-auto"
        >
          <DialogTitle>What this fix changes</DialogTitle>
          <DialogDescription id={`copy-fix-${finding.id}`}>
            A live page has no file to patch, so nothing is edited here. Below is the code Dragnet
            read, why it matters, and the exact guidance that goes to your clipboard.
          </DialogDescription>

          <div className="mt-4 flex flex-wrap items-center gap-2">
            <span
              className={cn(
                'border px-2 py-0.5 text-[10px] uppercase tracking-[0.08em]',
                severityTone[finding.severity],
              )}
            >
              {finding.severity}
            </span>
            <span className="text-[13px] text-ivory">{categoryLabel[finding.category]}</span>
            <span className="ml-auto break-all font-mono text-[11px] text-ash">{where}</span>
          </div>

          <section className="mt-4 border" aria-label="Code Dragnet read">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2">
              <span className="text-[10px] uppercase tracking-[0.08em] text-ash-dim">
                Code Dragnet read
              </span>
              <span className="font-mono text-[10px] text-ash-dim">{where}</span>
            </div>
            <pre
              tabIndex={0}
              className="scroll-thin max-h-48 overflow-auto whitespace-pre-wrap break-words px-4 py-3 font-mono text-[11px] leading-[1.7] text-ivory"
            >
              {finding.evidence}
            </pre>
          </section>

          <div className="mt-4 grid gap-4 border p-4 md:grid-cols-2">
            <div className="relative pl-4">
              <span aria-hidden className="absolute left-0 top-0 h-full w-0.5 bg-amber/80" />
              <div className="text-[10px] uppercase tracking-[0.08em] text-amber">
                Why it matters
              </div>
              <p className="mt-1 text-[13px] leading-[1.55] text-ivory">{finding.why}</p>
            </div>
            <div className="relative pl-4">
              <span aria-hidden className="absolute left-0 top-0 h-full w-0.5 bg-verdigris" />
              <div className="text-[10px] uppercase tracking-[0.08em] text-verdigris">
                How to fix it
              </div>
              <p className="mt-1 text-[13px] leading-[1.55] text-ivory">{finding.fix}</p>
            </div>
          </div>

          <section className="mt-4 border" aria-label="What gets copied">
            <div className="border-b px-4 py-2 text-[10px] uppercase tracking-[0.08em] text-ash-dim">
              What gets copied
            </div>
            <pre className="scroll-thin max-h-40 overflow-auto whitespace-pre-wrap break-words px-4 py-3 font-mono text-[11px] leading-[1.7] text-ash">
              {copied}
            </pre>
          </section>

          <div className="mt-5 flex flex-wrap items-center justify-end gap-2">
            <span
              role="status"
              aria-live="polite"
              className={cn(
                'mr-auto text-[11px]',
                state === 'failed' ? 'text-ember' : 'text-verdigris',
              )}
            >
              {state === 'copied'
                ? 'Copied — take it to your code.'
                : state === 'failed'
                  ? 'Copy failed — select the text above and copy it yourself.'
                  : ''}
            </span>
            <DialogClose asChild>
              <Button type="button" variant="ghost">
                Close
              </Button>
            </DialogClose>
            <Button type="button" variant="primary" onClick={() => void copy()}>
              {state === 'copied' ? 'Copied' : 'Copy to clipboard'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </>
  )
}
