import { useEffect, useRef, useState } from 'react'
import { Copy } from 'lucide-react'
import {
  api,
  type AgentInfo,
  type AgentsResponse,
} from '../../lib/api'
import { copyText } from '../../lib/clipboard'
import { Button } from '../ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '../ui/dialog'
import { agentName } from './format'
import { readCarbonProblem } from './useCarbon'

const AGENT_IDS: AgentInfo['id'][] = ['claude', 'codex', 'opencode']

/** What the screen needs to keep waiting after a tab switch or an app switch. */
export type AnalysisStart = {
  agent: AgentInfo['id']
  /** Empty means the agent's own default model. */
  model: string
  /** ISO time of the launch: only a plan created after it counts. */
  startedAt: string
}

const storageKey = (appId: number) => `sentinel.carbon.analysis.${appId}`

/** The waiting state for one app, or null. A broken value means nothing to wait for. */
export function readAnalysis(appId: number): AnalysisStart | null {
  try {
    const parsed = JSON.parse(sessionStorage.getItem(storageKey(appId)) ?? 'null') as
      | Partial<AnalysisStart>
      | null
    if (
      parsed &&
      typeof parsed.startedAt === 'string' &&
      typeof parsed.agent === 'string' &&
      AGENT_IDS.includes(parsed.agent as AgentInfo['id']) &&
      !Number.isNaN(Date.parse(parsed.startedAt))
    ) {
      return {
        agent: parsed.agent as AgentInfo['id'],
        model: typeof parsed.model === 'string' ? parsed.model : '',
        startedAt: parsed.startedAt,
      }
    }
  } catch {
    /* sessionStorage unavailable or unreadable: no waiting state */
  }
  return null
}

export function saveAnalysis(appId: number, start: AnalysisStart) {
  try {
    sessionStorage.setItem(storageKey(appId), JSON.stringify(start))
  } catch {
    /* storage unavailable: the panel still works for this visit */
  }
}

export function clearAnalysis(appId: number) {
  try {
    sessionStorage.removeItem(storageKey(appId))
  } catch {
    /* nothing to clear */
  }
}

function elapsedText(startedMs: number, nowMs: number): string {
  const seconds = Math.max(0, Math.floor((nowMs - startedMs) / 1000))
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`
}

/** A measure job may be stamped a moment before the plan it measures is stored. */
const JOB_SKEW_MS = 2_000

/** How long to watch for this run's measure job before showing the stored plan. */
const MEASURE_GRACE_MS = 20_000

function PromptDialog({
  open,
  onOpenChange,
  appId,
  agent,
  model,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  appId: number
  agent: AgentInfo['id']
  model: string
}) {
  const [prompt, setPrompt] = useState('')
  const [problem, setProblem] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [copied, setCopied] = useState<'idle' | 'done' | 'failed'>('idle')

  useEffect(() => {
    if (!open) return
    let alive = true
    setLoading(true)
    setProblem(null)
    setPrompt('')
    setCopied('idle')
    api
      .carbonAgentLaunch(appId, {
        agent,
        model: model || undefined,
        analyze: true,
        dryRun: true,
      })
      .then((result) => {
        if (!alive) return
        if (result.prompt?.trim()) setPrompt(result.prompt)
        else setProblem('The core did not return the prompt.')
      })
      .catch((e) => {
        if (alive) setProblem(readCarbonProblem(e).message)
      })
      .finally(() => {
        if (alive) setLoading(false)
      })
    return () => {
      alive = false
    }
  }, [open, appId, agent, model])

  async function copy() {
    if (!prompt) return
    setCopied((await copyText(prompt)) ? 'done' : 'failed')
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        aria-describedby="carbon-prompt-desc"
        className="w-[min(760px,calc(100vw-2rem))]"
      >
        <DialogTitle>The analysis prompt</DialogTitle>
        <DialogDescription id="carbon-prompt-desc">
          This is exactly what your agent was given: your stack, Sentinel’s technique list, and the
          rules it works under. Nothing here was sent anywhere; copy it if you would rather run the
          analysis yourself.
        </DialogDescription>

        {loading && <p className="mt-4 text-[13px] text-ash">Asking the core for the prompt…</p>}
        {problem && (
          <p role="alert" className="mt-4 text-[13px] leading-relaxed text-gold">
            {problem}
          </p>
        )}

        {prompt && (
          <textarea
            readOnly
            value={prompt}
            aria-label="The analysis prompt"
            spellCheck={false}
            className="scroll-thin mt-4 h-[min(46vh,360px)] w-full resize-none rounded-md border border-seam bg-void px-3 py-2 font-mono text-[11px] leading-relaxed text-ash focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
            onFocus={(e) => e.currentTarget.select()}
          />
        )}

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <p role="status" className="text-[11px] text-ash">
            {copied === 'done'
              ? 'Copied to the clipboard.'
              : copied === 'failed'
                ? 'The clipboard is not available here. Select the text and copy it yourself.'
                : ''}
          </p>
          <Button
            type="button"
            variant="secondary"
            disabled={!prompt}
            onClick={() => void copy()}
          >
            <Copy className="size-4" strokeWidth={1.5} aria-hidden />
            {copied === 'done' ? 'Copied' : 'Copy prompt'}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}

/**
 * The calm panel after "Analyze with my agent": what the agent is doing, how
 * long it has been at it, and the way out. It polls the plan every two seconds
 * until one written by the agent, after the launch, appears; then it hands
 * back to the screen, which follows the measure job with the usual stepper and
 * lands on the plan. `onLanded` fires for a running measure job (the screen
 * shows the stepper) and for a finished one (the screen shows the plan).
 */
export function AnalysisWaiting({
  appId,
  appName,
  start,
  agents,
  onLanded,
  onStop,
}: {
  appId: number
  appName: string
  start: AnalysisStart
  agents: AgentsResponse | null
  onLanded: () => void
  onStop: () => void
}) {
  const [phase, setPhase] = useState<'analyzing' | 'measuring'>('analyzing')
  /** When the agent's plan was stored; only a measure job from then on is this run's. */
  const [planCreatedMs, setPlanCreatedMs] = useState<number | null>(null)
  const [promptOpen, setPromptOpen] = useState(false)
  const [now, setNow] = useState(() => Date.now())
  /** The screen re-renders often; polling must not restart because of it. */
  const landed = useRef(onLanded)
  landed.current = onLanded

  const startedMs = Date.parse(start.startedAt)
  const startedLabel = Number.isFinite(startedMs) ? startedMs : Date.now()

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [])

  // Wait for a plan the agent wrote after this launch. Anything else — an older
  // template plan, an agent plan from last time — is not this run's answer.
  useEffect(() => {
    let alive = true
    let timer = 0
    async function look() {
      try {
        const plan = await api.carbonPlan(appId)
        if (!alive) return
        const created = Date.parse(plan.created)
        if (
          plan.origin === 'agent' &&
          Number.isFinite(created) &&
          Number.isFinite(startedMs) &&
          created > startedMs
        ) {
          setPlanCreatedMs(created)
          setPhase('measuring')
          return
        }
      } catch {
        /* the core may still be settling; the next tick tries again */
      }
      if (alive) timer = window.setTimeout(look, 2000)
    }
    timer = window.setTimeout(look, 400)
    return () => {
      alive = false
      window.clearTimeout(timer)
    }
  }, [appId, startedMs])

  // The plan is stored just before its measure job starts, so the two stamps can
  // differ by a moment. Only a measure job that began with this plan ends the
  // wait: a scan or verify job, or a measure job from an earlier run, says
  // nothing about the plan just detected.
  useEffect(() => {
    if (phase !== 'measuring') return
    let alive = true
    let timer = 0
    const began = Date.now()
    const floorMs = planCreatedMs ?? startedMs
    async function look() {
      try {
        const job = await api.carbonJob(appId)
        if (!alive) return
        const jobStarted = Date.parse(job.started)
        if (
          job.kind === 'measure' &&
          Number.isFinite(jobStarted) &&
          Number.isFinite(floorMs) &&
          jobStarted >= floorMs - JOB_SKEW_MS
        ) {
          landed.current()
          return
        }
      } catch {
        /* no job yet; keep looking */
      }
      if (!alive) return
      // A measure job can be skipped when another one is already running, so
      // this plan may never get its own. The plan is stored either way: after a
      // short grace, show it rather than leave the user waiting.
      if (Date.now() - began > MEASURE_GRACE_MS) {
        landed.current()
        return
      }
      timer = window.setTimeout(look, 1000)
    }
    timer = window.setTimeout(look, 300)
    return () => {
      alive = false
      window.clearTimeout(timer)
    }
  }, [phase, appId, startedMs, planCreatedMs])

  const agentLabel = agents?.agents.find((a) => a.id === start.agent)?.name ?? agentName(start.agent)
  const modelText = start.model.trim() || 'its default model'
  const elapsed = elapsedText(startedLabel, now)

  return (
    <section
      aria-labelledby="carbon-analysis-title"
      className="mx-auto max-w-[640px] py-8 min-[720px]:py-12"
    >
      <p role="status" aria-live="polite" className="sr-only">
        {phase === 'measuring'
          ? 'Your plan is in. Measuring what ships.'
          : `Your agent is analyzing ${appName}.`}
      </p>

      <div className="border border-seam px-5 py-6 min-[720px]:px-7 min-[720px]:py-7">
        <p className="flex items-center gap-2 text-[11px] uppercase tracking-[0.14em] text-gold">
          <span
            aria-hidden
            className="size-1.5 animate-pulse rounded-full bg-gold motion-reduce:animate-none"
          />
          {phase === 'measuring' ? 'Measuring' : 'Analyzing'}
        </p>

        <h2
          id="carbon-analysis-title"
          className="mt-3 font-display text-[26px] leading-[1.2] tracking-[-0.01em] text-ivory min-[720px]:text-[30px]"
        >
          {phase === 'measuring' ? (
            'Your plan is in. Measuring what ships.'
          ) : (
            <>Your agent is analyzing {appName}</>
          )}
        </h2>

        <p className="mt-3 max-w-[62ch] text-[13px] leading-relaxed text-ash">
          {phase === 'measuring' ? (
            'Sentinel is building a throwaway copy and measuring what a copier can read from what ships. Your folder is not changed.'
          ) : (
            <>
              {agentLabel} · {modelText} is working in a terminal on this machine. This usually takes
              a few minutes.
            </>
          )}
        </p>

        {phase === 'analyzing' && (
          <ul className="mt-5 space-y-2 border-t border-seam/70 pt-4 text-[12px] leading-relaxed text-ash">
            <li className="flex gap-2.5">
              <span aria-hidden className="mt-[7px] size-1 shrink-0 rounded-full bg-gold/70" />
              Reads the whole project: entry points, build setup, what ships to the browser and what
              stays on the server.
            </li>
            <li className="flex gap-2.5">
              <span aria-hidden className="mt-[7px] size-1 shrink-0 rounded-full bg-gold/70" />
              Picks the fewest changes that take the copy away, strongest first.
            </li>
            <li className="flex gap-2.5">
              <span aria-hidden className="mt-[7px] size-1 shrink-0 rounded-full bg-gold/70" />
              Changes nothing. It cannot write files; the plan comes back to Sentinel for you to
              review.
            </li>
          </ul>
        )}

        <div className="mt-6 flex flex-wrap items-center justify-between gap-x-4 gap-y-3 border-t border-seam/70 pt-4">
          <p className="font-mono text-[12px] tabular-nums text-ash" aria-hidden>
            {elapsed} elapsed
          </p>
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="secondary" size="sm" onClick={() => setPromptOpen(true)}>
              Show the prompt
            </Button>
            <Button type="button" variant="ghost" size="sm" onClick={onStop}>
              Stop waiting
            </Button>
          </div>
        </div>

        <p className="mt-3 text-[11px] leading-relaxed text-ash/80">
          Switch apps or tabs and come back: this panel keeps waiting. Your agent keeps running in
          its own terminal — Stop waiting does not close it.
        </p>
      </div>

      <PromptDialog
        open={promptOpen}
        onOpenChange={setPromptOpen}
        appId={appId}
        agent={start.agent}
        model={start.model}
      />
    </section>
  )
}
