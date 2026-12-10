import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { api, type ApplyAllResult, type DismissKind, type Finding } from '../lib/api'
import type { AppView } from '../lib/useApps'
import { AiTriageToggle } from '../components/AiTriageToggle'
import { AgentFixDialog } from '../components/AgentFixDialog'
import { ConsentDialog } from '../components/ConsentDialog'
import { DismissFindingDialog, dismissNote as noteForDismiss } from '../components/DismissFindingDialog'
import { DismissedList } from '../components/DismissedList'
import { FixDialog } from '../components/FixDialog'
import { FindingList } from '../components/dragnet/FindingList'
import { AutoFixDialog } from '../components/dragnet/AutoFixDialog'
import { NextStep, type AgentChoice } from '../components/dragnet/NextStep'
import { ScoreHero } from '../components/dragnet/ScoreHero'
import { RotationPanel } from '../components/dragnet/RotationPanel'
import { Toaster, type Toast } from '../components/dragnet/Toaster'
import { ProtectionsPanel } from '../components/fortify/ProtectionsPanel'
import { Button } from '../components/ui/button'
import { Callout, calloutClass } from '../components/screen/Callout'
import { EmptyState } from '../components/screen/EmptyState'
import { Screen } from '../components/screen/Panel'
import { Step } from '../components/screen/Step'
import { cn } from '../lib/utils'
import { useAgentChoice } from '../lib/useAgentChoice'
import { useDragnetScan } from '../lib/useDragnetScan'
import { copyText } from '../lib/clipboard'
import { useAppSelection } from '../lib/appSelection'
import type { CoreStatus } from '../lib/useCore'
import { splitNotes, useDragnetReport, useDragnetWork } from '../lib/useDragnetReport'
import { exposureOf } from '../lib/score'
import { countTotals, filterGroups, groupFindings, shortLocation, splitFindings } from '../lib/findings'

type UiState = 'never' | 'scanning' | 'ready' | 'working' | 'clean'

export function Dragnet({
  apps,
  status,
  onOpenApps,
}: {
  apps: AppView[]
  status: CoreStatus
  onOpenApps: () => void
}) {
  const { selectedId: selected } = useAppSelection()
  const app = apps.find((a) => a.id === selected)
  const hasFolder = Boolean(app?.root)
  /** The app currently on screen, for results that arrive after a switch. */
  const selectedRef = useRef<number | null>(selected)
  const { choice, setChoice, agents } = useAgentChoice()

  const [autoOpen, setAutoOpen] = useState(false)
  /** Exposure when the automatic fixes were opened, for the result toast's "before → after". */
  const autoFrom = useRef<number | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [query, setQuery] = useState('')

  /** Per-finding dialogs; the button that opened one gets focus back when it closes. */
  const [fixFor, setFixFor] = useState<Finding | null>(null)
  const [fixOpen, setFixOpen] = useState(false)
  const [agentFor, setAgentFor] = useState<Finding | null>(null)
  const [agentOpen, setAgentOpen] = useState(false)
  const [dismissFor, setDismissFor] = useState<Finding | null>(null)
  const [dismissOpen, setDismissOpen] = useState(false)
  const returnFocus = useRef<HTMLElement | null>(null)
  /** Set on success: the row is gone, so focus goes to the note instead. */
  const dismissDone = useRef(false)
  const [dismissNote, setDismissNote] = useState<string | null>(null)
  const dismissNoteRef = useRef<HTMLParagraphElement>(null)
  /** Bumped after a dismissal so the dismissed list reloads its count. */
  const [dismissVersion, setDismissVersion] = useState(0)
  /** The dismissed count the list reports; null until it loads or after a switch. */
  const [dismissedCount, setDismissedCount] = useState<number | null>(null)
  /** The count the working toast last measured from; null outside a working state. */
  const dismissBase = useRef<number | null>(null)

  const [toasts, setToasts] = useState<Toast[]>([])
  const toastSeq = useRef(0)
  const launching = useRef(false)

  const pushToast = useCallback((text: string, tone: Toast['tone'] = 'ok') => {
    toastSeq.current += 1
    const id = toastSeq.current
    setToasts((list) => [...list.slice(-2), { id, text, tone }])
  }, [])

  const dismissToast = useCallback(
    (id: number) => setToasts((list) => list.filter((t) => t.id !== id)),
    [],
  )

  const work = useDragnetWork(selected, pushToast)
  const { set: setWork, finish: finishWork, working } = work

  const onWatchExpired = useCallback(() => {
    if (selectedRef.current !== null) setWork(selectedRef.current, null)
  }, [setWork])

  const { report, history, fixed, applyReport, refresh } = useDragnetReport(
    selected,
    status,
    working?.since ?? null,
    onWatchExpired,
  )

  const {
    ai,
    aiOn,
    setAiOn,
    scanning,
    error,
    rulesOnly,
    announcement,
    consent,
    consentOpen,
    runScan,
    startScan,
    acceptConsent,
    changeConsentOpen,
  } = useDragnetScan({
    appId: selected,
    appName: app?.name ?? 'the app',
    status,
    selectedRef,
    onReport: applyReport,
  })

  /** Closable findings drive the score and the list; structural ones are listed and never scored. */
  const split = useMemo(() => splitFindings(report?.findings ?? []), [report])
  const closable = split.open
  const structural = split.structural

  useEffect(() => {
    selectedRef.current = selected
  }, [selected])

  // A switch clears the per-finding dialogs and the note, so nothing from one app acts on another.
  useEffect(() => {
    setFixFor(null)
    setFixOpen(false)
    setAgentFor(null)
    setAgentOpen(false)
    setDismissFor(null)
    setDismissOpen(false)
    setAutoOpen(false)
    setDismissNote(null)
    setDismissedCount(null)
    setActionError(null)
  }, [selected])

  // A stored report with no closable findings ends a working state (a reload, or a
  // watch tick that saw the fixes land).
  useEffect(() => {
    if (selected === null || working === null || report === null || closable.length > 0) return
    finishWork(selected, exposureOf(report))
  }, [report, closable, working, selected, finishWork])

  const isWorking = working !== null

  // A poll that changed the report may carry agent dismissals: reload the dismissed list with it.
  useEffect(() => {
    if (isWorking) setDismissVersion((v) => v + 1)
  }, [report, isWorking])

  // Toasts when the dismissed count grows while the agent works; the base is the count last measured.
  useEffect(() => {
    if (!isWorking) {
      dismissBase.current = null
      return
    }
    if (dismissedCount === null) return
    const base = dismissBase.current
    dismissBase.current = dismissedCount
    const grew = base === null ? 0 : dismissedCount - base
    if (grew > 0)
      pushToast(`Your agent marked ${grew} ${grew === 1 ? 'finding' : 'findings'} as not an issue. Review them under Dismissed.`)
  }, [isWorking, dismissedCount, pushToast])

  /** A dismissal leaves the stored report: re-read it so findings and exposure match the core. */
  function afterDismiss(appId: number, kind: DismissKind) {
    dismissDone.current = true
    setDismissVersion((v) => v + 1)
    const said = noteForDismiss(kind)
    setDismissNote(said)
    window.requestAnimationFrame(() => dismissNoteRef.current?.focus())
    refresh().catch(() => {
      if (selectedRef.current === appId)
        setDismissNote(`${said} The report did not refresh; scan again to see the new exposure.`)
    })
  }

  /** Opens the automatic fixes for review. Nothing is written until the dialog's Apply. */
  function openAutoFix() {
    if (selected === null || !report) return
    autoFrom.current = exposureOf(report)
    returnFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null
    setAutoOpen(true)
  }

  /** The dialog applied the fixes: re-read the report first, then say what moved. */
  async function autoApplied(appId: number, res: ApplyAllResult) {
    if (appId !== selectedRef.current) return
    const before = autoFrom.current
    let after: number | null = null
    try {
      const next = await refresh()
      after = next ? exposureOf(next) : null
    } catch {
      if (appId === selectedRef.current)
        setActionError('The fixes applied, but the report did not refresh. Scan again to see the new exposure.')
    }
    const n = res.applied.length
    const word = n === 1 ? 'fix' : 'fixes'
    const moved = before !== null && after !== null ? ` Exposure ${before} → ${after}.` : ''
    if (n === 0) pushToast('No automatic fix was applied.')
    else if (res.mode === 'branch' && res.branch)
      pushToast(`Applied ${n} ${word} on ${res.branch}.${moved} Review: git diff ${res.from ?? 'HEAD'}..${res.branch}`)
    else pushToast(`Applied ${n} ${word} in place.${moved}`)
    const k = res.skipped.length
    if (k > 0) pushToast(`${k} ${k === 1 ? 'fix' : 'fixes'} skipped: ${res.skipped[0].reason}`)
  }

  async function launchAgent(c: AgentChoice) {
    if (selected === null || launching.current || !report) return
    const appId = selected
    launching.current = true
    setChoice(c)
    setActionError(null)
    try {
      // The launcher routes on the stable ids the core lists as pending
      // ("D-" plus the fingerprint), not the report's display ids.
      const pending = await api.agentPending(appId)
      const ids = pending.items.filter((i) => i.section === 'dragnet').map((i) => i.id)
      if (ids.length === 0) {
        setActionError('Nothing is open for this app right now. Scan again to hand it over.')
        return
      }
      const res = await api.agentLaunch(appId, {
        items: ids,
        agent: c.agent,
        model: c.model.trim() || undefined,
      })
      if (appId !== selectedRef.current) return
      if (!res.launched) {
        setActionError('No terminal opened. Install a terminal the app can use, then try again.')
        return
      }
      setWork(appId, { since: Date.now(), from: exposureOf(report) })
      pushToast(`Opened a terminal in ${res.dir || app?.root || 'the app folder'}`)
    } catch (e) {
      if (appId === selectedRef.current) setActionError((e as Error).message)
    } finally {
      launching.current = false
    }
  }

  async function checkNow() {
    if (selected === null) return
    const appId = selected
    const next = await runScan()
    if (next && appId === selectedRef.current) finishWork(appId, exposureOf(next))
  }

  async function copyFix(f: Finding) {
    const ok = await copyText(`${f.fix}\n\n${shortLocation(f)}`)
    pushToast(
      ok ? 'Fix copied. Paste it where it belongs.' : 'Copy failed. Select the fix text and copy it yourself.',
      ok ? 'ok' : 'error',
    )
  }

  /** Opens a per-finding dialog and remembers the button that did it. */
  function open(set: (f: Finding | null) => void, setOpen: (v: boolean) => void, f: Finding) {
    returnFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null
    dismissDone.current = false
    set(f)
    setOpen(true)
  }

  function restoreFocus() {
    window.requestAnimationFrame(() => returnFocus.current?.focus())
  }

  const grouped = useMemo(() => groupFindings(closable), [closable])
  const counts = useMemo(() => countTotals(grouped), [grouped])
  const shown = useMemo(
    () => filterGroups(grouped, 'all', query).flatMap((g) => g.findings),
    [grouped, query],
  )
  const autofixable = closable.filter((f) => f.autofix).length
  const uiState: UiState = scanning
    ? 'scanning'
    : report === null
      ? 'never'
      : working
        ? 'working'
        : closable.length === 0
          ? 'clean'
          : 'ready'

  /** The "f" key: the one next step the state offers. */
  function primary() {
    if (uiState === 'never' || uiState === 'clean') void startScan()
    else if (uiState === 'working') void checkNow()
    else if (uiState === 'ready') {
      if (autofixable > 0) openAutoFix()
      else if (hasFolder && choice) void launchAgent(choice)
    }
  }

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) return
      const t = e.target as HTMLElement | null
      if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return
      if (document.querySelector('[role=dialog],[role=alertdialog]')) return
      if (e.key === 's') {
        e.preventDefault()
        void startScan()
      } else if (e.key === 'f') {
        e.preventDefault()
        primary()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  })

  const notes = splitNotes(report?.notes ?? [])

  const nextStep = (
    <NextStep
      state={uiState}
      hasFolder={hasFolder}
      counts={counts}
      autofixable={autofixable}
      agents={agents}
      choice={choice}
      error={actionError}
      onScan={() => void startScan()}
      onFixAuto={openAutoFix}
      onFixWithAgent={(c) => void launchAgent(c)}
      onChangeChoice={setChoice}
      onCheckNow={() => void checkNow()}
    />
  )

  return (
    <>
      <p role="status" className="sr-only">
        {announcement}
      </p>

      {apps.length === 0 && (
        <EmptyState
          title="Nothing to scan yet"
          action={
            <Button variant="primary" onClick={onOpenApps}>
              Add an app
            </Button>
          }
        >
          Add an app first — a live URL for a quick exposure check, or a source folder for the full pass.
        </EmptyState>
      )}

      {apps.length > 0 && (
        <Screen>
          {(error || rulesOnly || dismissNote) && (
            <div className="space-y-3">
              {error && (
                <Callout tone="ember" role="alert">
                  <p className="font-medium">The scan did not run.</p>
                  <p className="mt-1 break-words">{error}</p>
                  <p className="mt-1 text-[12px] text-ash">
                    Nothing was uploaded. Check that the core is running, that the app still exists, then scan again.
                  </p>
                </Callout>
              )}

              {rulesOnly && (
                <Callout className="flex flex-wrap items-center justify-between gap-3">
                  <p>The rules-only scan finds every leak Dragnet can see without a model. Nothing leaves this machine.</p>
                  <Button type="button" variant="secondary" size="sm" onClick={() => void runScan()} disabled={scanning}>
                    Scan without AI
                  </Button>
                </Callout>
              )}

              {dismissNote && (
                <p
                  ref={dismissNoteRef}
                  tabIndex={-1}
                  role="status"
                  className={cn(calloutClass('verdigris'), 'outline-none')}
                >
                  {dismissNote}
                </p>
              )}
            </div>
          )}

          <Step
            id="dragnet-step"
            step={1}
            title="Exposure"
            description="What your app hands to anyone who opens it: secrets, logic, source maps, prompts."
            action={
              <>
                <AiTriageToggle availability={ai} enabled={aiOn} onChange={setAiOn} busy={scanning} />
                {uiState !== 'never' && (
                  <Button
                    variant="secondary"
                    onClick={() => void startScan()}
                    disabled={status !== 'online' || selected === null || scanning}
                  >
                    {scanning ? 'Scanning…' : 'Scan again'}
                    <kbd aria-hidden className="ml-2 rounded border border-current/40 px-1 font-mono text-[10px] leading-4 opacity-70">
                      S
                    </kbd>
                  </Button>
                )}
              </>
            }
          >
            <div className="flex flex-col gap-5">
              <ScoreHero report={report} history={history} scanning={scanning} agentWorking={uiState === 'working'} />

              {uiState === 'never' && nextStep}

              {report && (notes.triage || notes.other.length > 0) && (
                <div className="space-y-1 text-[12px] text-ash">
                  {notes.triage && <p>AI triage: {notes.triage}</p>}
                  {notes.other.map((n) => (
                    <p key={n}>{n}</p>
                  ))}
                </div>
              )}
              {report && report.kind === 'url' && report.findings.length > 0 && (
                <p className="text-[12px] text-ash">
                  URL scans read the live page, so there is no file to patch. Copy a fix to take it to your code.
                </p>
              )}
              {report && exposureOf(report) === null && report.findings.length > 0 && (
                <p className="text-[12px] text-ash">
                  Partly read: some assets could not be fetched, so the number is not shown.
                </p>
              )}
              {!report && !scanning && (
                <p className="text-[13px] text-ash">
                  Run a scan. URL scans read only the page and its scripts; folder scans read your source and respect{' '}
                  <code className="font-mono text-ivory">.gitignore</code>.
                </p>
              )}
              {report && exposureOf(report) === null && report.findings.length === 0 && (
                <EmptyState
                  title="Not measured"
                  action={
                    <Button
                      variant="secondary"
                      onClick={() => void startScan()}
                      disabled={status !== 'online' || selected === null || scanning}
                    >
                      Scan again
                    </Button>
                  }
                >
                  Sentinel could not read anything in this app, so there is no exposure to show. Scan again once the app
                  or its folder is reachable.
                </EmptyState>
              )}
            </div>
          </Step>

          {report && (
            <Step
              id="dragnet-step"
              step={2}
              title="Fix what it found"
              description="Start with the most severe. Nothing is written without your confirmation."
            >
              <div className="flex flex-col gap-6">
                {uiState !== 'never' && uiState !== 'scanning' && nextStep}

                {selected !== null && (
                  <RotationPanel
                    key={`rotation-${selected}`}
                    appId={selected}
                    enabled={status === 'online'}
                    reportStamp={report.scannedAt ?? null}
                    onToast={pushToast}
                  />
                )}

                {(exposureOf(report) !== null || report.findings.length > 0) && (
                  <FindingList
                    findings={shown}
                    structural={structural}
                    structuralTotal={structural.length}
                    coverage={report.coverage}
                    fixed={fixed}
                    hasFolder={hasFolder}
                    query={query}
                    onQuery={setQuery}
                    onFixWithAgent={(f) => open(setAgentFor, setAgentOpen, f)}
                    onFixAuto={(f) => open(setFixFor, setFixOpen, f)}
                    onCopyFix={(f) => void copyFix(f)}
                    onDismiss={(f) => open(setDismissFor, setDismissOpen, f)}
                  />
                )}

                {selected !== null && (
                  <DismissedList
                    key={`dismissed-${selected}`}
                    appId={selected}
                    refreshKey={dismissVersion}
                    onCount={setDismissedCount}
                  />
                )}
              </div>
            </Step>
          )}

          {selected !== null && (
            <ProtectionsPanel
              key={`protect-${selected}`}
              appId={selected}
              hasFolder={hasFolder}
              enabled={status === 'online'}
              onToast={pushToast}
            />
          )}
        </Screen>
      )}

      {selected !== null && (
        <>
          <AutoFixDialog
            key={`autofix-${selected}`}
            open={autoOpen}
            onOpenChange={(o) => {
              if (!o) {
                setAutoOpen(false)
                restoreFocus()
              }
            }}
            appId={selected}
            onApplied={(res) => void autoApplied(selected, res)}
          />

          <FixDialog
            // Remount per finding so a previous patch never flashes in the new one.
            key={`fix-${fixFor?.id ?? 'none'}`}
            open={fixOpen}
            onOpenChange={setFixOpen}
            onClosed={() => {
              setFixFor(null)
              restoreFocus()
            }}
            appId={selected}
            finding={fixFor}
            // A patch needs files: any app with a source folder has them.
            canBranch={hasFolder}
            onApplied={(r) => pushToast(`Patched ${r.path || 'the file'}${r.branch ? ` on ${r.branch}` : ''}`)}
            onScanAgain={() => {
              setFixOpen(false)
              void startScan()
            }}
          />

          <AgentFixDialog
            // Remount per finding, as FixDialog does, so one finding's choices never show on another.
            key={`agent-${agentFor?.id ?? 'none'}`}
            open={agentOpen}
            onOpenChange={setAgentOpen}
            onClosed={() => {
              setAgentFor(null)
              restoreFocus()
            }}
            appId={selected}
            root={app?.root ?? ''}
            finding={agentFor}
            onRescan={() => {
              setAgentOpen(false)
              void startScan()
            }}
          />

          <DismissFindingDialog
            // Remount per finding, as the other dialogs do, so no stale wording shows.
            key={`dismiss-${dismissFor?.id ?? 'none'}`}
            open={dismissOpen}
            onOpenChange={setDismissOpen}
            onClosed={() => {
              setDismissFor(null)
              // A dismissal removes this row, so focus goes to the note (afterDismiss).
              if (!dismissDone.current) restoreFocus()
            }}
            appId={selected}
            finding={dismissFor}
            onDismissed={(_result, kind) => afterDismiss(selected, kind)}
          />
        </>
      )}

      <ConsentDialog
        open={consentOpen}
        onOpenChange={changeConsentOpen}
        consent={consent}
        appName={app?.name ?? 'this app'}
        onAccept={() => void acceptConsent()}
        busy={scanning}
      />

      <Toaster toasts={toasts} onDismiss={dismissToast} />
    </>
  )
}
