import { useEffect, useRef, useState, type ReactNode } from 'react'
import { ChevronDown } from 'lucide-react'
import {
  type AgentLaunchResult,
  type CarbonItem,
  type CarbonJob,
  type CarbonPlan,
} from '../lib/api'
import type { CoreStatus } from '../lib/useCore'
import { useAppSelection } from '../lib/appSelection'
import { useApps } from '../lib/useApps'
import { providerLabel, useAIStatus } from '../lib/useAIStatus'
import { useAgentChoice } from '../lib/useAgentChoice'
import { AgentLaunch } from '../components/agent/AgentLaunch'
import {
  AnalysisWaiting,
  clearAnalysis,
  readAnalysis,
  saveAnalysis,
  type AnalysisStart,
} from '../components/carbon/AnalysisWaiting'
import { Button } from '../components/ui/button'
import { Callout } from '../components/screen/Callout'
import { EmptyState as StopState } from '../components/screen/EmptyState'
import { Screen } from '../components/screen/Panel'
import { Step } from '../components/screen/Step'
import { ExposureHero } from '../components/carbon/ExposureHero'
import { JobStepper } from '../components/carbon/JobStepper'
import { OriginNote } from '../components/carbon/OriginNote'
import { PlanItemCard } from '../components/carbon/PlanItemCard'
import { ResultsPanel } from '../components/carbon/ResultsPanel'
import { ScanConsentDialog } from '../components/carbon/ScanConsentDialog'
import { useCarbon, type CarbonProblem } from '../components/carbon/useCarbon'
import { jobProblem } from '../components/carbon/format'
import { cn } from '../lib/utils'

/** The step title for each kind of run, so the screen names what is running. */
const JOB_STEP: Record<CarbonJob['kind'], string> = {
  scan: 'Scan the build',
  measure: 'Measure the build',
  verify: 'Check the app',
}

function Notice({ title, body }: { title: string; body: string }) {
  return <StopState title={title}>{body}</StopState>
}

function ProblemNote({ problem }: { problem: CarbonProblem }) {
  return (
    <Callout role="alert" className={problem.unavailable ? undefined : 'border-gold/40'}>
      <p className={cn('text-sm', problem.unavailable ? 'text-ivory' : 'text-gold')}>{problem.message}</p>
      <p className="mt-1 text-[12px] leading-relaxed text-ash">{problem.hint}</p>
      {problem.detail && <TechnicalDetails detail={problem.detail} />}
    </Callout>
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
    <div role="alert" className="flex flex-col items-start gap-2">
      <p className="text-sm text-ivory">{problem.message}</p>
      {problem.detail && <TechnicalDetails detail={problem.detail} />}
      <Button variant="secondary" size="sm" className="mt-3" onClick={onRetry}>
        Try again
      </Button>
    </div>
  )
}

function EmptyState({
  appId,
  appName,
  providerLine,
  sentLine,
  scanTag,
  scanning,
  checkingModel,
  problem,
  onScan,
  onAnalyzed,
}: {
  appId: number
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
  /** The analysis session really started: the screen waits for its plan. */
  onAnalyzed: (result: AgentLaunchResult) => void
}) {
  return (
    <Step
      id="carbon-step"
      step={1}
      title="Scan the build"
      description="Carbon reads the folder, builds a copy, and measures what a copier can read from what ships. Then it writes the shortest plan that takes it away."
    >
      <div className="grid gap-7 md:grid-cols-2 md:gap-10">
        <div className="flex flex-col items-start gap-2.5">
          <Button variant="primary" size="lg" onClick={onScan} loading={scanning} disabled={checkingModel}>
            Scan
          </Button>
          <p className="max-w-[44ch] text-[12px] leading-relaxed text-ash">
            {scanTag} · one click. {sentLine}
          </p>
        </div>


        <div className="flex flex-col items-start gap-2.5">
          <AgentLaunch
            appId={appId}
            analyze
            label="Analyze with my agent"
            variant="secondary"
            placement="up"
            align="start"
            dense
            size="lg"
            onLaunched={onAnalyzed}
          />
          <p className="max-w-[44ch] text-[12px] leading-relaxed text-ash">
            Your agent reads the whole project with the model you choose; it takes a few minutes and
            changes nothing.
          </p>
        </div>
      </div>

      <p className="mt-6 text-[12px] leading-relaxed text-ash">
        <span className="block max-w-[64ch]">{providerLine}</span>
      </p>
      {problem && (
        <div className="mt-4">
          <ProblemNote problem={problem} />
        </div>
      )}
    </Step>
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
    <div
      role="status"
      className="flex flex-col gap-4 min-[720px]:flex-row min-[720px]:items-start min-[720px]:justify-between min-[720px]:gap-6"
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
    </div>
  )
}

function RejectedDisclosure({ plan }: { plan: CarbonPlan }) {
  return (
    <details className="group">
      <summary className="flex min-h-10 cursor-pointer list-none items-center justify-between gap-3 py-2 [&::-webkit-details-marker]:hidden">
        <span className="text-[13px] text-ivory">Why not just obfuscate everything?</span>
        <ChevronDown
          className="size-4 shrink-0 text-ash transition-transform group-open:rotate-180"
          strokeWidth={1.5}
          aria-hidden
        />
      </summary>
      <div className="pt-2">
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
  const { agents, choice, setChoice } = useAgentChoice()

  const [consentOpen, setConsentOpen] = useState(false)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  /** Set after a launch: the calm panel that tells the user the agent has it. */
  const [launched, setLaunched] = useState<{ ids: string[] } | null>(null)
  const [announcement, setAnnouncement] = useState('')
  const consented = useRef(false)
  /** False until the first app fetch settles, so the screen never flashes "add an app". */
  const [appsChecked, setAppsChecked] = useState(false)
  const sawAppsLoading = useRef(false)
  /** The ids the last verification was asked about, for a retry after an error. */
  const verifyIds = useRef<string[]>([])
  /**
   * The running "Analyze with my agent" wait, restored from sessionStorage so
   * an app or tab switch does not lose it. Null when nothing is being waited on.
   */
  const [analysis, setAnalysis] = useState<AnalysisStart | null>(null)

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

  /** The agent started on the selected plan items: show it working until Check runs. */
  function agentWorking(result: AgentLaunchResult) {
    if (!app || appIdRef.current !== app.id) return
    setLaunched({ ids: [...selected] })
    setAnnouncement(`Your agent is working in ${result.terminal || 'a terminal'}.`)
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
   * The analysis session really started: keep waiting for the plan it writes.
   * The wait belongs to the app it was started on, even if the user moved away.
   */
  function analyzed(result: AgentLaunchResult) {
    if (!app) return
    const start: AnalysisStart = {
      agent: result.agent,
      model: result.model ?? '',
      startedAt: new Date().toISOString(),
    }
    saveAnalysis(app.id, start)
    if (appIdRef.current !== app.id) return
    setAnalysis(start)
    setAnnouncement(`Your agent is analyzing ${app.name} in ${result.terminal || 'a terminal'}.`)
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
      <Step
        id="carbon-step"
        step={1}
        title="Scan the build"
        description="Your agent reads the project and writes the plan. Carbon measures it when the plan lands."
      >
        <AnalysisWaiting
          appId={app?.id ?? 0}
          appName={app.name}
          start={analysis}
          agents={agents}
          onLanded={landOnPlan}
          onStop={stopWaiting}
        />
      </Step>
    )
  } else if (runningJob) {
    content = (
      <Step
        id="carbon-step"
        step={1}
        title={JOB_STEP[runningJob.kind]}
        description="Carbon runs each step in order and reports what it did as it finishes."
      >
        <JobStepper
          job={runningJob}
          retrying={carbon.starting === runningJob.kind}
          onRetry={() => retryJob(runningJob.kind)}
        />
      </Step>
    )
  } else if (!plan && erroredJob) {
    content = (
      <Step
        id="carbon-step"
        step={1}
        title={JOB_STEP[erroredJob.kind]}
        description="The run stopped before it finished. The steps show where it stopped."
      >
        <JobStepper
          job={erroredJob}
          retrying={carbon.starting === erroredJob.kind}
          onRetry={() => retryJob(erroredJob.kind)}
        />
        {carbon.actionError && (
          <div className="mt-5">
            <ProblemNote problem={carbon.actionError} />
          </div>
        )}
      </Step>
    )
  } else if (!carbon.loaded) {
    content = (
      <section className="py-14 text-center">
        <p className="text-sm text-ash">Looking at {app.name}…</p>
      </section>
    )
  } else if (carbon.problem && !plan) {
    content = (
      <StopState
        title="Carbon could not read this app"
        action={
          <Button variant="secondary" onClick={() => void carbon.refresh()}>
            Try again
          </Button>
        }
      >
        <p>{carbon.problem.message}</p>
        <p className="mt-2 text-[12px]">{carbon.problem.hint}</p>
        {carbon.problem.detail && <TechnicalDetails detail={carbon.problem.detail} />}
      </StopState>
    )
  } else if (!plan) {
    content = (
      <EmptyState
        appId={app?.id ?? 0}
        appName={app.name}
        providerLine={providerLine}
        sentLine={sentLine}
        scanTag={scanKind}
        scanning={carbon.starting === 'scan'}
        checkingModel={ai.state === 'checking'}
        problem={carbon.actionError}
        onScan={requestScan}
        onAnalyzed={analyzed}
      />
    )
  } else {
    content = (
      <>
        {launched && (
          <AgentWorking onCheck={check} onRescan={rescan} checking={carbon.starting === 'verify'} />
        )}

        {erroredJob && !launched && (
          <JobStoppedNote job={erroredJob} onRetry={() => retryJob(erroredJob.kind)} />
        )}

        {carbon.problem && <ProblemNote problem={carbon.problem} />}
        {carbon.actionError && <ProblemNote problem={carbon.actionError} />}

        <Step
          id="carbon-step"
          step={1}
          title={verify ? 'Result' : 'Exposure'}
          description={
            verify
              ? 'What a copier can read before and after the change, and the checks that ran on the hardened copy.'
              : 'What a copier can read from what ships, measured before any change.'
          }
        >
          {verify ? (
            <ResultsPanel before={before} verify={verify} history={carbon.measurements} />
          ) : (
            <ExposureHero measurement={before} summary={plan.summary} appName={app.name} />
          )}
        </Step>

        <Step
          id="carbon-step"
          step={2}
          title="What to change"
          description={
            plan.items.length > 0
              ? `${plan.items.length} ${plan.items.length === 1 ? 'change' : 'changes'}, strongest first. ${
                  verify
                    ? 'Check again after your agent makes another change. A change that fails is marked on its card.'
                    : 'Recommended changes are selected.'
                }`
              : 'Nothing to change'
          }
        >
          {plan.items.length > 0 ? (
            <div>
              {plan.items.map((item: CarbonItem, index) => {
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
              })}
            </div>
          ) : (
            <p className="max-w-[70ch] text-[13px] leading-relaxed text-ash">
              Nothing to harden from what Sentinel can see. Rescan after you change the app.
            </p>
          )}
          <div className="mt-6 flex flex-col gap-3">
            <RejectedDisclosure plan={plan} />
            <OriginNote plan={plan} />
          </div>
        </Step>

        <Step
          id="carbon-step"
          step={3}
          title="Apply"
          description={
            verify
              ? 'Check again after your agent makes another change. Carbon measures the copy and runs your checks.'
              : 'Your agent works on a branch and reverts anything that breaks the app.'
          }
          action={
            launched ? undefined : (
              <>
                {verify ? (
                  <Button variant="primary" onClick={check} loading={carbon.starting === 'verify'}>
                    Check my app
                  </Button>
                ) : plan.items.length > 0 ? (
                  <AgentLaunch
                    appId={app?.id ?? 0}
                    agents={agents}
                    choice={choice}
                    onChoice={setChoice}
                    items={[...selected]}
                    label="Harden with my agent"
                    disabled={selected.size === 0}
                    onLaunched={agentWorking}
                  />
                ) : null}
                <AgentLaunch
                  appId={app?.id ?? 0}
                  agents={agents}
                  choice={choice}
                  onChoice={setChoice}
                  analyze
                  label="Re-analyze with my agent"
                  variant="secondary"
                  disabled={carbon.starting !== null}
                  onLaunched={analyzed}
                />
                <Button variant="secondary" onClick={rescan} disabled={carbon.starting !== null}>
                  Rescan
                </Button>
              </>
            )
          }
        >
          <p className="text-sm text-ivory">
            {plan.items.length > 0
              ? `${selected.size} of ${plan.items.length} ${
                  plan.items.length === 1 ? 'change' : 'changes'
                } selected`
              : 'Nothing to change — rescan after you change the app.'}
          </p>
        </Step>
      </>
    )
  }

  return (
    <>
      <p role="status" className="sr-only">
        {announcement}
      </p>

      <Screen>{content}</Screen>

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
