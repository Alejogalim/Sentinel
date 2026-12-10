import { useEffect, useRef, useState, type ReactNode } from 'react'
import { api, CoreError, type MazeBundle, type MazeProblem } from '../lib/api'
import type { AppView } from '../lib/useApps'
import { useAppSelection } from '../lib/appSelection'
import type { CoreStatus } from '../lib/useCore'
import { ApplyPanel, type PublishStep } from '../components/maze/ApplyPanel'
import { CheckPanel } from '../components/maze/CheckPanel'
import { PlanPanel } from '../components/maze/PlanPanel'
import { ResultPanel } from '../components/maze/ResultPanel'
import { VerifyPanel } from '../components/maze/VerifyPanel'
import { ProblemNote, TechnicalDetails } from '../components/maze/ProblemNote'
import { useMazeLive } from '../components/maze/useMazeLive'
import { navigateTo } from '../components/perimeter/nav'
import { Button } from '../components/ui/button'
import { EmptyState } from '../components/screen/EmptyState'
import { Screen } from '../components/screen/Panel'

type Problem = { message: string; hint: string; detail?: string }

type FlowStep = 'check' | 'plan' | 'apply' | 'verify' | 'result'

/** A deliberate stop, not a stack: a headline, one hint, and the core's words behind it. */
function Notice({
  title,
  body,
  children,
}: {
  title: string
  body: string
  children?: ReactNode
}) {
  return (
    <EmptyState title={title} action={children}>
      {body}
    </EmptyState>
  )
}

/**
 * A severity the core did not send (or sent misspelled) must not slip through,
 * so anything that is not explicitly "warn" is treated as blocking.
 */
function normaliseProblems(input: unknown): MazeProblem[] {
  if (!Array.isArray(input)) return []
  return input.map((raw) => {
    const p = (raw ?? {}) as Partial<MazeProblem>
    return {
      field: typeof p.field === 'string' ? p.field : '',
      rule: typeof p.rule === 'string' ? p.rule : '',
      detail: typeof p.detail === 'string' ? p.detail : '',
      raw: typeof p.raw === 'string' && p.raw ? p.raw : undefined,
      severity: p.severity === 'warn' ? 'warn' : 'block',
    } satisfies MazeProblem
  })
}

function verdictOf(e: unknown): MazeProblem[] {
  if (!(e instanceof CoreError)) return []
  const body = e.body as { problems?: unknown } | undefined
  return normaliseProblems(body?.problems)
}

/**
 * Live › Maze: the five-step flow — check the gateway, review one list of
 * notice files and traps, apply with the user's agent or publish with Sentinel,
 * verify what answers, and read the real counts Perimeter recorded.
 */
export function Maze({ apps, status }: { apps: AppView[]; status: CoreStatus }) {
  const { selectedId } = useAppSelection()
  const app = apps.find((a) => a.id === selectedId) ?? null
  const maze = useMazeLive(app?.id ?? null, status)

  const [bundle, setBundle] = useState<MazeBundle | null>(null)
  /** The last linter verdict, from a draft or a publish in this session. */
  const [problems, setProblems] = useState<MazeProblem[]>([])
  /** False until Sentinel itself runs the checks; a stored bundle was checked when signed. */
  const [checksRan, setChecksRan] = useState(false)
  const [publishStep, setPublishStep] = useState<PublishStep | null>(null)
  const [publishProblem, setPublishProblem] = useState<Problem | null>(null)
  const [announcement, setAnnouncement] = useState('')

  const publishing = publishStep !== null
  const appRef = useRef<number | null>(null)
  appRef.current = app?.id ?? null

  // A bundle belongs to one app. Reading the stored one is not a failure when
  // it answers 404: that is the normal state before the first publish.
  useEffect(() => {
    setBundle(null)
    setProblems([])
    setChecksRan(false)
    setPublishProblem(null)
    setPublishStep(null)
    setAnnouncement('')
    if (selectedId === null || status !== 'online') return
    let alive = true
    api.mazeBundle(selectedId).then(
      (stored) => {
        if (alive && stored && typeof stored === 'object') setBundle(stored)
      },
      () => {
        /* no stored bundle yet */
      },
    )
    return () => {
      alive = false
    }
  }, [selectedId, status])

  async function publish() {
    if (!app || publishing) return
    const appId = app.id
    setPublishProblem(null)
    setProblems([])
    setChecksRan(false)
    setPublishStep('draft')
    setAnnouncement('Writing the notice files and traps…')
    try {
      const draft = await api.mazeDraft(appId)
      if (appRef.current !== appId) return
      const found = normaliseProblems(draft.problems)
      setProblems(found)
      setChecksRan(true)
      const next = draft.bundle
      if (!next || typeof next !== 'object') {
        setPublishStep(null)
        setPublishProblem({
          message: 'Sentinel could not write the files. Nothing was published.',
          hint: 'Your app was not touched and Perimeter keeps serving the previous version. Try again.',
        })
        setAnnouncement('The publish stopped before anything was written.')
        return
      }
      setBundle(next)
      const blocks = found.filter((p) => p.severity === 'block')
      if (blocks.length > 0) {
        setPublishStep(null)
        setAnnouncement(
          `The publish stopped at the checks. ${blocks.length} ${
            blocks.length === 1 ? 'problem blocks' : 'problems block'
          } it. Nothing was published.`,
        )
        return
      }

      setPublishStep('sign')
      setAnnouncement('The checks passed. Signing and publishing…')
      const approval = await api.mazeApprove(appId)
      if (appRef.current !== appId) return
      const verdict = normaliseProblems(approval.problems)
      setProblems(verdict)
      setChecksRan(true)
      if (approval.bundle && typeof approval.bundle === 'object') setBundle(approval.bundle)
      if (!approval.approved || !approval.bundle?.signature?.trim()) {
        setPublishStep(null)
        if (verdict.every((p) => p.severity !== 'block')) {
          setPublishProblem({
            message: 'Sentinel did not publish this version. Nothing was published.',
            hint: 'Perimeter keeps serving the previous version. Try again in a moment.',
          })
        }
        setAnnouncement('The checks did not pass. Nothing was published.')
        return
      }
      setPublishStep(null)
      setAnnouncement('Published. Perimeter starts serving this version within a few seconds.')
      void maze.refresh(true)
    } catch (e) {
      if (appRef.current !== appId) return
      const verdict = verdictOf(e)
      if (verdict.length > 0) {
        setProblems(verdict)
        setChecksRan(true)
      }
      setPublishStep(null)
      const blocked = verdict.some((p) => p.severity === 'block')
      if (!blocked) {
        setPublishProblem({
          message: 'Sentinel did not finish publishing. Nothing was published.',
          hint: 'Perimeter keeps serving the previous version. Try again in a moment.',
          detail: (e instanceof Error ? e.message.trim() : '') || undefined,
        })
      }
      setAnnouncement(
        blocked
          ? 'The publish stopped at the checks. Nothing was published.'
          : 'The publish failed. Nothing was published.',
      )
    }
  }

  const live = maze.live
  const blocks = problems.filter((p) => p.severity === 'block')

  const current: FlowStep = (() => {
    if (!live) return 'check'
    if (!live.perimeter.connected && !live.published) return 'check'
    if (!live.published) return bundle ? 'apply' : 'plan'
    const verified =
      live.perimeter.connected &&
      live.perimeter.match &&
      live.served.length > 0 &&
      live.served.every((s) => s.ok) &&
      (!live.repo.checked || (live.repo.leaks.length === 0 && live.repo.sentinelIgnored))
    return verified ? 'result' : 'verify'
  })()
  const order: FlowStep[] = ['check', 'plan', 'apply', 'verify', 'result']
  const isDone = (step: FlowStep) => order.indexOf(step) < order.indexOf(current)


  let content: ReactNode
  if (status !== 'online') {
    content = (
      <Notice
        title="The core is offline"
        body="Maze reads, checks and signs through the local core on :7710. Start it with make dev, then come back."
      />
    )
  } else if (!app) {
    content = (
      <Notice
        title="Add an app first"
        body="Maze writes the notice files and traps for one app at a time, because the terms and the routes belong to that app."
      >
        <Button variant="primary" onClick={() => navigateTo('apps')}>
          Open Apps
        </Button>
      </Notice>
    )
  } else if (!maze.loaded) {
    content = (
      <section className="py-14 text-center">
        <p className="text-sm text-ash">Looking at {app.name}…</p>
      </section>
    )
  } else if (maze.problem?.unavailable) {
    content = (
      <EmptyState title="Maze’s check is not in this core build yet">
        {maze.problem.hint}
        {maze.problem.detail && <TechnicalDetails>{maze.problem.detail}</TechnicalDetails>}
      </EmptyState>
    )
  } else if (maze.problem) {
    content = (
      <EmptyState
        title="Maze could not read this app"
        action={
          <Button variant="secondary" onClick={() => void maze.refresh()}>
            Try again
          </Button>
        }
      >
        <p>{maze.problem.hint}</p>
        <div className="mt-3 text-left">
          <ProblemNote message={maze.problem.message} detail={maze.problem.detail} />
        </div>
      </EmptyState>
    )
  } else if (!live) {
    content = (
      <Notice
        title="Maze could not read this app"
        body="The core answered without the details this screen needs. Nothing was changed; try again."
      >
        <Button variant="secondary" onClick={() => void maze.refresh()}>
          Try again
        </Button>
      </Notice>
    )
  } else {
    content = (
      <>
        {maze.refreshProblem && (
          <p role="status" className="text-[12px] leading-relaxed text-gold">
            Could not check again just now; showing the last answer.
          </p>
        )}
        {publishProblem && (
          <ProblemNote
            message={publishProblem.message}
            hint={publishProblem.hint}
            detail={publishProblem.detail}
          />
        )}
        <CheckPanel
          appId={app.id}
          appName={app.name}
          hasFolder={app.hasFolder}
          live={live}
          done={isDone('check')}
        />
        <PlanPanel
          app={app}
          bundle={bundle}
          problems={problems}
          checksRan={checksRan}
          published={Boolean(live.published)}
          onSaved={(message) => setAnnouncement(message)}
          done={isDone('plan')}
        />
        <ApplyPanel
          appId={app.id}
          appName={app.name}
          hasFolder={app.hasFolder}
          published={live.published}
          step={publishStep}
          blocks={blocks}
          onPublish={() => void publish()}
          onLaunched={(result) => {
            setAnnouncement(
              `Your agent is working in ${result.terminal || 'a terminal'}. Sentinel checks again in a few seconds.`,
            )
            void maze.refresh(true)
          }}
          done={isDone('apply')}
        />
        <VerifyPanel
          live={live}
          overview={maze.overview}
          refreshing={maze.refreshing}
          onCheck={() => void maze.refresh()}
          done={isDone('verify')}
        />
        <ResultPanel appName={app.name} live={live} />
      </>
    )
  }

  return (
    <>
      <p role="status" className="sr-only">
        {announcement}
      </p>

      <Screen>
        {content}
      </Screen>
    </>
  )
}
