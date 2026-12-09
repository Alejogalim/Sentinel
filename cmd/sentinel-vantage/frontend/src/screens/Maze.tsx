import { useEffect, useRef, useState, type ReactNode } from 'react'
import { api, CoreError, type MazeBundle, type MazeProblem } from '../lib/api'
import type { AppView } from '../lib/useApps'
import { useAppSelection } from '../lib/appSelection'
import type { CoreStatus } from '../lib/useCore'
import { AgentLaunch } from '../components/agent/AgentLaunch'
import { SectionFlow, type SectionStep } from '../components/agent/SectionFlow'
import { ApplyPanel, type PublishStep } from '../components/maze/ApplyPanel'
import { CheckPanel, StatusHero } from '../components/maze/CheckPanel'
import { PlanPanel } from '../components/maze/PlanPanel'
import { ResultPanel } from '../components/maze/ResultPanel'
import { VerifyPanel } from '../components/maze/VerifyPanel'
import { ProblemNote, TechnicalDetails } from '../components/maze/ProblemNote'
import { count, publishedLine } from '../components/maze/format'
import { useMazeLive } from '../components/maze/useMazeLive'
import { navigateTo } from '../components/perimeter/nav'
import { Button } from '../components/ui/button'

type Problem = { message: string; hint: string; detail?: string }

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
    <section className="mx-auto max-w-[560px] py-12">
      <h2 className="text-[22px] font-medium tracking-[-0.01em] text-ivory">{title}</h2>
      <p className="mt-3 text-[14px] leading-relaxed text-ash">{body}</p>
      {children}
    </section>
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

  const current: SectionStep = (() => {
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
  const order: SectionStep[] = ['check', 'plan', 'apply', 'verify', 'result']
  const done = order.slice(0, order.indexOf(current))

  const showFooter = Boolean(status === 'online' && app && live && !maze.problem)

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
        <Button variant="primary" className="mt-5" onClick={() => navigateTo('apps')}>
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
      <section className="mx-auto max-w-[560px] py-12">
        <Notice title="Maze’s check is not in this core build yet" body={maze.problem.hint} />
        {maze.problem.detail && <TechnicalDetails>{maze.problem.detail}</TechnicalDetails>}
      </section>
    )
  } else if (maze.problem) {
    content = (
      <section className="mx-auto max-w-[560px] py-12">
        <Notice title="Maze could not read this app" body={maze.problem.hint} />
        <ProblemNote message={maze.problem.message} detail={maze.problem.detail} />
        <Button variant="secondary" className="mt-4" onClick={() => void maze.refresh()}>
          Try again
        </Button>
      </section>
    )
  } else if (!live) {
    content = (
      <Notice
        title="Maze could not read this app"
        body="The core answered without the details this screen needs. Nothing was changed; try again."
      >
        <Button variant="secondary" className="mt-4" onClick={() => void maze.refresh()}>
          Try again
        </Button>
      </Notice>
    )
  } else {
    content = (
      <>
        <StatusHero appName={app.name} live={live} />
        <div className="mt-5">
          <SectionFlow current={current} done={done} />
        </div>
        {maze.refreshProblem && (
          <p role="status" className="mt-2 text-[11px] leading-relaxed text-gold">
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
        <div className="mt-6 space-y-8">
          <CheckPanel appId={app.id} appName={app.name} hasFolder={app.hasFolder} live={live} />
          <PlanPanel
            app={app}
            bundle={bundle}
            problems={problems}
            checksRan={checksRan}
            published={Boolean(live.published)}
            onSaved={(message) => setAnnouncement(message)}
          />
          <ApplyPanel
            appName={app.name}
            hasFolder={app.hasFolder}
            step={publishStep}
            blocks={blocks}
          />
          <VerifyPanel
            live={live}
            overview={maze.overview}
            refreshing={maze.refreshing}
            onCheck={() => void maze.refresh()}
          />
          <ResultPanel appName={app.name} live={live} />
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

      {showFooter && app && live && (
        <>
          <div aria-hidden className="h-16" />
          <div
            data-maze-footer
            className="sticky bottom-0 z-20 -mx-6 border-t border-seam bg-void px-6 py-3"
          >
            <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
              <div>
                <p className="text-sm text-ivory">
                  {publishedLine(live.published)}
                  {live.published && (
                    <span className="text-ash">
                      {' '}
                      · {count(live.published.honest, 'file', 'files')} ·{' '}
                      {count(live.published.traps, 'trap', 'traps')}
                    </span>
                  )}
                </p>
                {!app.hasFolder && (
                  <p className="mt-0.5 text-[11px] text-ash">
                    Add {app.name}’s source folder on the Apps screen to let your agent write the
                    files into it.
                  </p>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <AgentLaunch
                  appId={app.id}
                  items={['M-honest', 'M-trap']}
                  label="Add to my app with my agent"
                  disabled={!app.hasFolder || publishing}
                  onLaunched={(result) => {
                    setAnnouncement(
                      `Your agent is working in ${result.terminal || 'a terminal'}. Sentinel checks again in a few seconds.`,
                    )
                    void maze.refresh(true)
                  }}
                />
                <Button
                  variant={app.hasFolder ? 'secondary' : 'primary'}
                  onClick={() => void publish()}
                  loading={publishing}
                  disabled={publishing}
                >
                  Publish to Perimeter
                </Button>
                <Button
                  variant="ghost"
                  onClick={() => void maze.refresh()}
                  loading={maze.refreshing}
                  disabled={publishing}
                >
                  Check again
                </Button>
              </div>
            </div>
          </div>
        </>
      )}
    </>
  )
}
