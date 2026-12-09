import { useEffect, useRef, useState, type ReactNode } from 'react'
import { ChevronDown, ScanSearch } from 'lucide-react'
import {
  api,
  type AgentsResponse,
  type CarbonItem,
  type CarbonJob,
  type CarbonPlan,
} from '../lib/api'
import type { CoreStatus } from '../lib/useCore'
import { useAppSelection } from '../lib/appSelection'
import { useApps } from '../lib/useApps'
import { providerLabel, useAIStatus } from '../lib/useAIStatus'
import { useAgentChoice } from '../lib/useAgentChoice'
import { AgentLaunch } from '../components/carbon/AgentLaunch'
import {
  AnalysisWaiting,
  clearAnalysis,
  readAnalysis,
  saveAnalysis,
  type AnalysisStart,
} from '../components/carbon/AnalysisWaiting'
import type { AgentChoice } from '../components/dragnet/NextStep'
import { Button } from '../components/ui/button'
import { ExposureHero } from '../components/carbon/ExposureHero'
import { JobStepper } from '../components/carbon/JobStepper'
import { OriginNote } from '../components/carbon/OriginNote'
import { PlanItemCard } from '../components/carbon/PlanItemCard'
import { ResultsPanel } from '../components/carbon/ResultsPanel'
import { ScanConsentDialog } from '../components/carbon/ScanConsentDialog'
import { readCarbonProblem, useCarbon, type CarbonProblem } from '../components/carbon/useCarbon'
import { jobProblem } from '../components/carbon/format'
import { cn } from '../lib/utils'

function Notice({ title, body }: { title: string; body: string }) {
  return (
    <section className="mx-auto max-w-[560px] py-12">
      <h2 className="text-[22px] font-medium tracking-[-0.01em] text-ivory">{title}</h2>
      <p className="mt-3 text-[14px] leading-relaxed text-ash">{body}</p>
    </section>
  )
}

function ProblemNote({ problem }: { problem: CarbonProblem }) {
  return (
    <div
      role="alert"
      className={cn(
        'mt-5 border px-4 py-3',
        problem.unavailable ? 'border-seam' : 'border-gold/40',
      )}
    >
      <p className={cn('text-sm', problem.unavailable ? 'text-ivory' : 'text-gold')}>
        {problem.message}
      </p>
      <p className="mt-1 text-[12px] leading-relaxed text-ash">{problem.hint}</p>
      {problem.detail && <TechnicalDetails detail={problem.detail} />}
    </div>
  )
}

/** The core's raw words, never the headline: one disclosure, no stack in the page. */
function TechnicalDetails({ detail }: { detail: string }) {
  return (
    <details className="group mt-1.5">
      <summary className="w-fit cursor-pointer list-none text-[11px] text-ash hover:text-ivory [&::-webkit-details-marker]:hidden">
        Technical details
      </summary>
      <p className="mt-1 break-words font-mono text-[11px] leading-relaxed text-ash/90">{detail}</p>
    </details>
  )
}

function JobStoppedNote({ job, onRetry }: { job: CarbonJob; onRetry: () => void }) {
  const problem = jobProblem(job.error ?? '')
  return (
    <div role="alert" className="mb-5 border border-ember/40 px-4 py-3">
      <p className="text-sm text-ivory">{problem.message}</p>
      {problem.detail && <TechnicalDetails detail={problem.detail} />}
      <Button variant="secondary" size="sm" className="mt-3" onClick={onRetry}>
        Try again
      </Button>
    </div>
  )
}

function EmptyState({
  appName,
  providerLine,
  sentLine,
  scanTag,
  scanning,
  checkingModel,
  problem,
  onScan,
  agents,
  choice,
  analyzeBusy,
  onChoice,
  onAnalyze,
}: {
  appName: string
  providerLine: string
  sentLine: string
  /** What Scan runs on: Sentinel Cloud, a local model, or the checklist. */
  scanTag: string
  scanning: boolean
  /** The AI status is still loading; a scan now could silently use templates. */
  checkingModel: boolean
  problem: CarbonProblem | null
  onScan: () => void
  agents: AgentsResponse | null
  choice: AgentChoice | null
  analyzeBusy: boolean
  onChoice: (c: AgentChoice) => void
  onAnalyze: (c: AgentChoice) => void
}) {
  return (
    <section className="mx-auto max-w-[720px] py-10 text-center min-[720px]:py-16">
      <div className="mx-auto flex size-11 items-center justify-center border border-seam">
        <ScanSearch className="size-5 text-gold" strokeWidth={1.5} aria-hidden />
      </div>
      <h2 className="mt-6 break-words font-display text-[30px] leading-[1.15] tracking-[-0.01em] text-ivory min-[720px]:text-[38px]">
        See what a copier gets from {appName}
      </h2>
      <p className="mx-auto mt-4 max-w-[52ch] text-[14px] leading-relaxed text-ash">
        Carbon reads the folder, builds a copy, and measures what a copier can read from what ships.
        Then it writes the shortest plan that takes it away.
      </p>

      <div className="mx-auto mt-9 grid gap-7 min-[720px]:grid-cols-[1fr_1px_1fr] min-[720px]:items-start min-[720px]:gap-0">
        <div className="flex flex-col items-center gap-2.5 min-[720px]:px-6">
          <Button
            variant="primary"
            size="lg"
            className="min-w-[15rem]"
            onClick={onScan}
            loading={scanning}
            disabled={checkingModel}
          >
            Scan
          </Button>
          <p className="max-w-[36ch] text-[11px] leading-relaxed text-ash">
            {scanTag} · one click. {sentLine}
          </p>
        </div>

        <span aria-hidden className="hidden w-px self-stretch bg-seam min-[720px]:block" />

        <div className="flex flex-col items-center gap-2.5 min-[720px]:px-6">
          <AgentLaunch
            label="Analyze with my agent"
            variant="secondary"
            placement="up"
            align="center"
            dense
            wide
            size="lg"
            agents={agents}
            choice={choice}
            disabled={false}
            busy={analyzeBusy}
            onChoice={onChoice}
            onLaunch={onAnalyze}
          />
          <p className="max-w-[38ch] text-[11px] leading-relaxed text-ash">
            Your agent reads the whole project with the model you choose; it takes a few minutes and
            changes nothing.
          </p>
        </div>
      </div>

      <p className="mx-auto mt-7 max-w-[64ch] text-[11px] leading-relaxed text-ash/80">
        {providerLine}
      </p>
      {problem && <ProblemNote problem={problem} />}
    </section>
  )
}

function AgentWorking({
  onCheck,
  onRescan,
  checking,
}: {
  onCheck: () => void
  onRescan: () => void
  checking: boolean
}) {
  return (
    <section
      role="status"
      className="border border-gold/30 px-5 py-4 min-[720px]:flex min-[720px]:items-start min-[720px]:justify-between min-[720px]:gap-6"
    >
      <div>
        <p className="flex items-center gap-2 text-sm text-ivory">
          <span aria-hidden className="size-1.5 animate-pulse rounded-full bg-gold motion-reduce:animate-none" />
          Your agent is working in a terminal
        </p>
        <p className="mt-1.5 max-w-[64ch] text-[13px] leading-relaxed text-ash">
          It reads the plan, makes one commit per change, and runs the checks after each. Anything
          that breaks your app is reverted before it moves on.
        </p>
      </div>
      <div className="mt-4 flex shrink-0 flex-wrap gap-2 min-[720px]:mt-0">
        <Button variant="primary" onClick={onCheck} loading={checking}>
          Check my app
        </Button>
        <Button variant="secondary" onClick={onRescan}>
          Rescan
        </Button>
      </div>
    </section>
  )
}

function RejectedDisclosure({ plan }: { plan: CarbonPlan }) {
  return (
    <details className="group border border-seam">
      <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-5 py-4 [&::-webkit-details-marker]:hidden">
        <span className="text-[13px] text-ivory">Why not just obfuscate everything?</span>
        <ChevronDown
          className="size-4 shrink-0 text-ash transition-transform group-open:rotate-180"
          strokeWidth={1.5}
          aria-hidden
        />
      </summary>
      <div className="border-t border-seam px-5 py-4">
        <p className="max-w-[76ch] text-[12px] leading-relaxed text-ash">
          These are the techniques the research measured and Carbon does not recommend for your
          app. Each buys time at best, and some actively mislead.
        </p>
        {plan.rejected.length > 0 ? (
          <ul className="mt-3 divide-y divide-seam/60">
            {plan.rejected.map((r) => (
              <li key={r.id} className="py-2.5">
                <p className="text-[13px] text-ivory">{r.title}</p>
                <p className="mt-0.5 max-w-[76ch] text-[12px] leading-relaxed text-ash">{r.reason}</p>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-3 text-[12px] text-ash">Nothing was rejected for this stack.</p>
        )}
      </div>
    </details>
  )
}

export function Carbon({ status }: { status: CoreStatus }) {
  const { apps, loading: appsLoading } = useApps(status)
  const { selectedId } = useAppSelection()
  const app = apps.find((a) => a.id === selectedId) ?? null
  const carbon = useCarbon(app?.id ?? null, status)
  const ai = useAIStatus(status)
  const { choice, setChoice, agents } = useAgentChoice()

  const [consentOpen, setConsentOpen] = useState(false)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  /** Set after a launch: the calm panel that tells the user the agent has it. */
  const [launched, setLaunched] = useState<{ ids: string[] } | null>(null)
  const [launchProblem, setLaunchProblem] = useState<CarbonProblem | null>(null)
  const [announcement, setAnnouncement] = useState('')
  const consented = useRef(false)
  const launching = useRef(false)
  /** False until the first app fetch settles, so the screen never flashes "add an app". */
  const [appsChecked, setAppsChecked] = useState(false)
  const sawAppsLoading = useRef(false)
  const [launchBusy, setLaunchBusy] = useState(false)
  /** The ids the last verification was asked about, for a retry after an error. */
  const verifyIds = useRef<string[]>([])
  /**
   * The running "Analyze with my agent" wait, restored from sessionStorage so
   * an app or tab switch does not lose it. Null when nothing is being waited on.
   */
  const [analysis, setAnalysis] = useState<AnalysisStart | null>(null)
  const [analyzeBusy, setAnalyzeBusy] = useState(false)
  const analyzing = useRef(false)

  const plan = carbon.plan
  const planKey = plan ? `${plan.appId}:${plan.created}` : null
  /** The app on screen now, for a launch that settles after the user switched. */
  const appIdRef = useRef<number | null>(null)
  appIdRef.current = app?.id ?? null

  // Every new plan starts with the recommended changes selected; a refresh of
  // the same plan keeps whatever the user chose.
  useEffect(() => {
    setSelected(new Set(plan?.items.map((item) => item.id) ?? []))
    // Keyed by the plan's identity, not its object: a refresh that only updates
    // item statuses must not uncheck what the user chose.
  }, [planKey])

  useEffect(() => {
    if (appsLoading) sawAppsLoading.current = true
    else if (sawAppsLoading.current) setAppsChecked(true)
  }, [appsLoading])

  // A switch starts clean: no launch panel or consent dialog from another app.
  // The analysis wait is per app, so it is restored from this app's own slot.
  useEffect(() => {
    setLaunched(null)
    setLaunchProblem(null)
    setConsentOpen(false)
    consented.current = false
    verifyIds.current = []
    setAnnouncement('')
    setAnalysis(app ? readAnalysis(app.id) : null)
  }, [app?.id])

  // A verify belongs to the plan it was run against. A rescan writes a newer
  // plan, and the old result must not dress the new one up.
  const verify = (() => {
    if (!carbon.verify || !plan) return null
    const created = new Date(carbon.verify.created).getTime()
    const planCreated = new Date(plan.created).getTime()
    if (!Number.isNaN(created) && !Number.isNaN(planCreated) && created < planCreated) return null
    return carbon.verify
  })()

  const after = verify?.measurement ?? null
  const before = (() => {
    const measurements = carbon.measurements
    if (measurements.length === 0) return null
    if (after) {
      const index = measurements.findIndex((m) => m.id === after.id)
      if (index > 0) return measurements[index - 1]
      if (index === 0) return null
      const at = new Date(after.created).getTime()
      for (let i = measurements.length - 1; i >= 0; i--) {
        if (new Date(measurements[i].created).getTime() < at) return measurements[i]
      }
      return null
    }
    return measurements[measurements.length - 1]
  })()

  const verdicts = new Map((verify?.items ?? []).map((v) => [v.id, v]))
  const runningJob = carbon.job?.state === 'running' ? carbon.job : null
  const erroredJob = carbon.job?.state === 'error' ? carbon.job : null
  // A plan with no items still needs its Rescan (and Check my app when there is
  // a verify): the way out must never disappear with the last item.
  const showFooter = Boolean(
    plan && app?.hasFolder && !runningJob && !carbon.unavailable && !launched && !analysis,
  )

  const cloud = ai.state === 'ready' && !ai.ai.local
  const scanKind =
    ai.state === 'ready' && ai.ai.configured !== false
      ? ai.ai.local
        ? 'Your model, on this machine'
        : 'Sentinel Cloud'
      : ai.state === 'ready' || ai.state === 'unavailable'
        ? 'Sentinel’s checklist'
        : 'One click'
  const providerLine =
    ai.state === 'ready'
      ? ai.ai.configured === false
        ? 'No model is set up, so Scan’s plan comes from Sentinel’s built-in checklist.'
        : `Scan’s plan is written by ${providerLabel(ai.ai.provider)}${
            ai.ai.model ? ` using ${ai.ai.model}` : ''
          }${ai.ai.local ? ', on this machine' : ''}.`
      : ai.state === 'unavailable'
        ? 'No model is set up, so Scan’s plan comes from Sentinel’s built-in checklist.'
        : 'Checking which model will write Scan’s plan.'
  const sentLine =
    ai.state === 'ready' && ai.ai.local
      ? 'It reads up to 200 KB of your code here; secrets are masked.'
      : ai.state === 'ready' && ai.ai.configured !== false
        ? 'It reads up to 200 KB of your code; secrets are masked.'
        : 'It builds a copy and measures what ships; no code leaves this machine.'

  function requestScan() {
    if (!app) return
    setLaunchProblem(null)
    if (cloud && !consented.current) {
      setConsentOpen(true)
      return
    }
    void carbon.start('scan', { consent: cloud })
  }

  function rescan() {
    setLaunched(null)
    requestScan()
  }

  function check() {
    const ids = launched?.ids.length ? launched.ids : [...selected]
    verifyIds.current = ids
    setLaunched(null)
    setAnnouncement('Checking the hardened copy.')
    void carbon.start('verify', ids.length > 0 ? { ids } : undefined)
  }

  /** A retry repeats the original request: a verify keeps the ids it was asked about. */
  function retryJob(kind: CarbonJob['kind']) {
    void carbon.start(kind, {
      consent: kind === 'scan' && cloud,
      ids: kind === 'verify' && verifyIds.current.length ? verifyIds.current : undefined,
    })
  }

  async function harden(c: AgentChoice) {
    if (!app || !plan || launching.current) return
    const ids = [...selected]
    if (ids.length === 0) return
    launching.current = true
    setLaunchBusy(true)
    setLaunchProblem(null)
    setChoice(c)
    try {
      const result = await api.carbonAgentLaunch(app.id, {
        agent: c.agent,
        model: c.model || undefined,
        hardeningIds: ids,
      })
      if (!result.launched) {
        setLaunchProblem({
          message: 'Your agent did not start.',
          hint: 'Open Settings to check the terminal, then try again. Nothing was written to your app.',
          unavailable: false,
        })
        return
      }
      setLaunched({ ids })
      setAnnouncement(`Your agent is working in ${result.terminal || 'a terminal'}.`)
    } catch (e) {
      setLaunchProblem(readCarbonProblem(e))
    } finally {
      launching.current = false
      setLaunchBusy(false)
    }
  }

  function toggleItem(id: string, checked: boolean) {
    setSelected((prev) => {
      const next = new Set(prev)
      if (checked) next.add(id)
      else next.delete(id)
      return next
    })
  }

  /**
   * Hands the analysis to the user's own agent: Sentinel opens a terminal with
   * the brief and the MCP tool, and this screen waits for the plan that call
   * writes. Nothing in the app folder is touched, so there is nothing to undo.
   */
  async function analyze(c: AgentChoice) {
    if (!app || analyzing.current) return
    analyzing.current = true
    setAnalyzeBusy(true)
    setLaunchProblem(null)
    setChoice(c)
    const start: AnalysisStart = {
      agent: c.agent,
      model: c.model,
      startedAt: new Date().toISOString(),
    }
    const launchedAppID = app.id
    try {
      const result = await api.carbonAgentLaunch(launchedAppID, {
        agent: c.agent,
        model: c.model || undefined,
        analyze: true,
      })
      if (!result.launched) {
        setLaunchProblem({
          message: 'Your agent did not start.',
          hint: 'Open Settings to check the terminal, then try again. Nothing was written to your app.',
          unavailable: false,
        })
        return
      }
      // The wait belongs to the app it was started on, even if the user moved away.
      saveAnalysis(launchedAppID, start)
      if (appIdRef.current !== launchedAppID) return
      setAnalysis(start)
      setAnnouncement(`Your agent is analyzing ${app.name} in ${result.terminal || 'a terminal'}.`)
    } catch (e) {
      if (appIdRef.current === launchedAppID) setLaunchProblem(readCarbonProblem(e))
    } finally {
      analyzing.current = false
      setAnalyzeBusy(false)
    }
  }

  /**
   * The plan landed (and the measure job started or finished): read it in first,
   * then drop the waiting panel, so the swap is straight to the plan or its
   * stepper instead of a "looking at your app" blink.
   */
  async function landOnPlan() {
    try {
      await carbon.refresh()
    } finally {
      const id = appIdRef.current
      if (id !== null) clearAnalysis(id)
      setAnalysis(null)
      setAnnouncement('Your plan is ready.')
    }
  }

  /** Stop watching. The agent keeps running in its own terminal. */
  function stopWaiting() {
    const id = appIdRef.current
    if (id !== null) clearAnalysis(id)
    setAnalysis(null)
    setAnnouncement('Stopped waiting. Your agent keeps working in its terminal.')
  }

  let content: ReactNode
  if (status !== 'online') {
    content = (
      <Notice
        title="The core is offline"
        body="Carbon builds and measures through the local core on :7710. Start it with make dev, then come back."
      />
    )
  } else if (!app && !appsChecked) {
    content = (
      <section className="py-14 text-center">
        <p className="text-sm text-ash">Looking at your apps…</p>
      </section>
    )
  } else if (!app) {
    content = (
      <Notice
        title="Add an app to harden"
        body="Carbon works on one app at a time. Add a name and the folder where its code lives on the Apps screen, then come back."
      />
    )
  } else if (!app.hasFolder) {
    content = (
      <Notice
        title={`Carbon needs ${app.name}’s source folder`}
        body="It builds a copy of the app and measures what ships, so a live link alone is not enough. Add the folder where the code lives on the Apps screen, then come back."
      />
    )
  } else if (carbon.unavailable) {
    content = (
      <Notice
        title="Carbon v2 is not in this core build yet"
        body="The screen is ready: scan, plan, hand off, and verify start working as soon as the core ships these routes. Rebuild the core to pick them up."
      />
    )
  } else if (analysis) {
    // The agent is reading the project in its own terminal. This panel owns the
    // screen until the plan it writes is stored, then hands back so the usual
    // stepper follows the measure job.
    content = (
      <AnalysisWaiting
        appId={app.id}
        appName={app.name}
        start={analysis}
        agents={agents}
        onLanded={landOnPlan}
        onStop={stopWaiting}
      />
    )
  } else if (runningJob) {
    content = (
      <JobStepper
        job={runningJob}
        retrying={carbon.starting === runningJob.kind}
        onRetry={() => retryJob(runningJob.kind)}
      />
    )
  } else if (!plan && erroredJob) {
    content = (
      <>
        <JobStepper
          job={erroredJob}
          retrying={carbon.starting === erroredJob.kind}
          onRetry={() => retryJob(erroredJob.kind)}
        />
        {carbon.actionError && (
          <div className="mx-auto max-w-[560px]">
            <ProblemNote problem={carbon.actionError} />
          </div>
        )}
      </>
    )
  } else if (!carbon.loaded) {
    content = (
      <section className="py-14 text-center">
        <p className="text-sm text-ash">Looking at {app.name}…</p>
      </section>
    )
  } else if (carbon.problem && !plan) {
    content = (
      <section className="mx-auto max-w-[560px] py-12">
        <Notice title="Carbon could not read this app" body={carbon.problem.message} />
        <p className="mt-2 text-[12px] text-ash">{carbon.problem.hint}</p>
        {carbon.problem.detail && <TechnicalDetails detail={carbon.problem.detail} />}
        <Button variant="secondary" className="mt-4" onClick={() => void carbon.refresh()}>
          Try again
        </Button>
      </section>
    )
  } else if (!plan) {
    content = (
      <EmptyState
        appName={app.name}
        providerLine={providerLine}
        sentLine={sentLine}
        scanTag={scanKind}
        scanning={carbon.starting === 'scan'}
        checkingModel={ai.state === 'checking'}
        problem={carbon.actionError ?? launchProblem}
        onScan={requestScan}
        agents={agents}
        choice={choice}
        analyzeBusy={analyzeBusy}
        onChoice={setChoice}
        onAnalyze={(c) => void analyze(c)}
      />
    )
  } else {
    content = (
      <>
        {launched && (
          <div className="mb-5">
            <AgentWorking onCheck={check} onRescan={rescan} checking={carbon.starting === 'verify'} />
          </div>
        )}

        {erroredJob && !launched && (
          <JobStoppedNote
            job={erroredJob}
            onRetry={() => retryJob(erroredJob.kind)}
          />
        )}

        {carbon.problem && <ProblemNote problem={carbon.problem} />}
        {carbon.actionError && <ProblemNote problem={carbon.actionError} />}
        {launchProblem && <ProblemNote problem={launchProblem} />}

        <div className={carbon.problem || carbon.actionError || launchProblem || erroredJob ? 'mt-5' : ''}>
          {verify ? (
            <ResultsPanel before={before} verify={verify} history={carbon.measurements} />
          ) : (
            <ExposureHero measurement={before} summary={plan.summary} appName={app.name} />
          )}
        </div>

        <section aria-labelledby="carbon-plan-title" className="mt-10">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h2 id="carbon-plan-title" className="text-[17px] font-medium tracking-[-0.01em] text-ivory">
              What to change
            </h2>
            <p className="text-[12px] text-ash">
              {plan.items.length > 0
                ? `${plan.items.length} ${plan.items.length === 1 ? 'change' : 'changes'}, strongest first`
                : 'Nothing to change'}
            </p>
          </div>
          {plan.items.length > 0 && (
            <p className="mt-2 max-w-[76ch] text-[12px] leading-relaxed text-ash">
              {verify
                ? 'Check again after your agent makes another change. A change that fails is marked on its card.'
                : 'Recommended changes are selected. Your agent works on a branch and reverts anything that breaks the app.'}
            </p>
          )}
          <div className="mt-4 border-t border-seam">
            {plan.items.length > 0 ? (
              plan.items.map((item: CarbonItem, index) => {
                const verdict = verdicts.get(item.id)
                return (
                  <PlanItemCard
                    key={item.id}
                    item={item}
                    rank={index + 1}
                    checked={selected.has(item.id)}
                    status={verdict?.verdict ?? item.status}
                    statusDetail={verdict?.detail}
                    onToggle={toggleItem}
                  />
                )
              })
            ) : (
              <p className="max-w-[70ch] py-6 text-[13px] leading-relaxed text-ash">
                Nothing to harden from what Sentinel can see. Rescan after you change the app.
              </p>
            )}
          </div>
        </section>

        <div className="mt-6">
          <RejectedDisclosure plan={plan} />
          <OriginNote plan={plan} />
        </div>
      </>
    )
  }

  return (
    <>
      <p role="status" className="sr-only">
        {announcement}
      </p>

      {content}

      {showFooter && plan && (
        <>
          <div aria-hidden className="h-16" />
          <div
            data-carbon-footer
            className="sticky bottom-0 z-20 -mx-6 border-t border-seam bg-void px-6 py-3"
          >
            <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
              <p className="text-sm text-ivory">
                {plan.items.length > 0
                  ? `${selected.size} of ${plan.items.length} ${
                      plan.items.length === 1 ? 'change' : 'changes'
                    } selected`
                  : 'Nothing to change — rescan after you change the app.'}
              </p>
              <div className="flex flex-wrap items-center gap-2">
                {verify ? (
                  <Button
                    variant="primary"
                    onClick={check}
                    loading={carbon.starting === 'verify'}
                  >
                    Check my app
                  </Button>
                ) : plan.items.length > 0 ? (
                  <AgentLaunch
                    agents={agents}
                    choice={choice}
                    disabled={selected.size === 0}
                    busy={launchBusy}
                    onChoice={setChoice}
                    onLaunch={(c) => void harden(c)}
                  />
                ) : null}
                <AgentLaunch
                  label="Re-analyze with my agent"
                  variant="secondary"
                  agents={agents}
                  choice={choice}
                  disabled={carbon.starting !== null || launchBusy}
                  busy={analyzeBusy}
                  onChoice={setChoice}
                  onLaunch={(c) => void analyze(c)}
                />
                <Button variant="secondary" onClick={rescan} disabled={carbon.starting !== null}>
                  Rescan
                </Button>
              </div>
            </div>
          </div>
        </>
      )}

      <ScanConsentDialog
        open={consentOpen}
        onOpenChange={setConsentOpen}
        appName={app?.name ?? 'this app'}
        provider={ai.state === 'ready' ? providerLabel(ai.ai.provider) : 'the cloud provider'}
        model={ai.state === 'ready' ? ai.ai.model : ''}
        busy={carbon.starting === 'scan'}
        onAccept={() => {
          consented.current = true
          setConsentOpen(false)
          void carbon.start('scan', { consent: true })
        }}
      />
    </>
  )
}
