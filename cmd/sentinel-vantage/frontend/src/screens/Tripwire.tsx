import { useCallback, useEffect, useRef, useState } from 'react'
import {
  api,
  CoreError,
  type Canary,
  type MarkCheck,
  type TripwireApply,
  type TripwireCheck,
  type TripwireGenerate,
} from '../lib/api'
import type { AppView } from '../lib/useApps'
import type { CoreStatus } from '../lib/useCore'
import { useAppSelection } from '../lib/appSelection'
import { useAgentChoice } from '../lib/useAgentChoice'
import { useSettings } from '../lib/useSettings'
import { AgentLaunchButton } from '../components/AgentLaunchButton'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody, CardTitle } from '../components/ui/card'
import { ApplyMarksDialog } from '../components/tripwire/ApplyMarksDialog'
import { DecodeSection } from '../components/tripwire/DecodeSection'
import { MarksTable } from '../components/tripwire/MarksTable'
import { StepCard } from '../components/tripwire/StepCard'
import { AUTO_KINDS } from '../components/tripwire/kinds'

type Problem = { message: string; hint: string; unavailable?: boolean }

/** The core's own words when it gave any; a plain sentence otherwise. */
function readProblem(e: unknown): Problem {
  if (e instanceof CoreError) {
    const said = e.message.trim()
    if (e.status === 404 && /app not found/i.test(said)) {
      return {
        message: 'That app no longer exists.',
        hint: 'Remove it from the list or add it again. Nothing was written to your app.',
      }
    }
    if (e.status === 404 || e.status === 501) {
      return {
        message: 'This core build has no Tripwire routes yet.',
        hint: 'Marks start working once the Go side ships them. Nothing was written to your app.',
        unavailable: true,
      }
    }
    if (e.status === 409) {
      if (/already planted/i.test(said)) {
        return {
          message: 'These marks are already in the source.',
          hint: 'Nothing was written. Check them, or generate a new set and preview a new patch.',
        }
      }
      if (/changed since this preview/i.test(said)) {
        return {
          message: 'The patch changed since you previewed it.',
          hint: 'Preview again and review the new diff. Nothing was written to your app.',
        }
      }
      if (/no local source/i.test(said)) {
        return {
          message: 'This app has no local source to patch.',
          hint: 'Add the source folder on Apps, or check a suspected copy below. Nothing was written.',
        }
      }
    }
    return {
      message: said || `The core answered ${e.status}.`,
      hint: 'Nothing was written to your app. Try again; if it keeps failing, the core log on :7710 has the reason.',
    }
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return {
    message: said || 'The core did not answer.',
    hint: 'Tripwire runs on the local core at :7710. Start it with make dev and try again. Nothing was written to your app.',
  }
}

/** A malformed row must not crash the table; only what the core named is shown. */
function canariesOf(input: unknown): Canary[] {
  if (!Array.isArray(input)) return []
  return input.filter(
    (c): c is Canary => Boolean(c) && typeof c === 'object' && typeof (c as Canary).value === 'string',
  )
}

/** A check the screen can read: lists it did not get read as empty, never as a count. */
function checkOf(input: TripwireCheck): TripwireCheck {
  const raw = (input && typeof input === 'object' ? input : {}) as Partial<TripwireCheck>
  return {
    mode: typeof raw.mode === 'string' ? raw.mode : '',
    ran: Boolean(raw.ran),
    reason: typeof raw.reason === 'string' ? raw.reason : '',
    command: typeof raw.command === 'string' ? raw.command : '',
    marks: Array.isArray(raw.marks)
      ? raw.marks.filter((m): m is MarkCheck => Boolean(m) && typeof m === 'object')
      : [],
    shipped: typeof raw.shipped === 'number' ? raw.shipped : 0,
    total: typeof raw.total === 'number' ? raw.total : 0,
  }
}

/**
 * The core's own sentence about the model, plus where to change it. A refused
 * cloud call is a setting, not a fault, so the hint names Settings rather than
 * offering a retry that would fail the same way.
 */
function consentHint(aiError: string): string {
  const said = aiError.trim()
  const where = /consent/i.test(said)
    ? 'Settings → AI: review cloud snippets, or use a local model.'
    : 'Settings → AI.'
  return said ? `${said}. ${where}` : where
}

function ErrorNote({ error }: { error: Problem }) {
  return (
    <div role="alert" className="rounded-md border border-ember/40 bg-void px-4 py-3">
      <p className="text-sm text-ember">{error.message}</p>
      <p className="mt-1 text-xs text-ash">{error.hint}</p>
    </div>
  )
}

/**
 * Tripwire's flow, in three steps: write marks that look like the app's own
 * text, data and code; read the marks back; then put them where a copying agent
 * will swallow them. The app is the shell's choice, so the screen never offers a
 * second picker.
 */
export function Tripwire({ apps, status }: { apps: AppView[]; status: CoreStatus }) {
  const { selectedId: selected } = useAppSelection()
  const app = apps.find((a) => a.id === selected)
  const hasFolder = Boolean(app?.root)
  const { choice, setChoice, agents } = useAgentChoice()
  // The install's own AI consent setting, read the way Dragnet's scan reads it:
  // the core runs a hosted model only for a request carrying consent while that
  // setting allows cloud calls. Pressing Generate is the request; the setting is
  // the standing permission. Without it the core answers with aiError and the
  // screen says which Settings switch to turn on.
  const settings = useSettings(status)
  const aiConsent =
    settings.availability.state === 'ready' && settings.availability.settings.ai.consentPreview

  const [canaries, setCanaries] = useState<Canary[]>([])
  const [origin, setOrigin] = useState<'ai' | 'template' | null>(null)
  /** How many of the marks the model wrote; null when the core did not say. */
  const [aiCount, setAiCount] = useState<number | null>(null)
  const [aiError, setAiError] = useState<string | null>(null)
  const [loadingCanaries, setLoadingCanaries] = useState(false)
  const [canariesProblem, setCanariesProblem] = useState<Problem | null>(null)

  const [generating, setGenerating] = useState(false)
  const [generateProblem, setGenerateProblem] = useState<Problem | null>(null)
  const [confirmRegenerate, setConfirmRegenerate] = useState(false)

  const [applyOpen, setApplyOpen] = useState(false)
  const [applyTrigger, setApplyTrigger] = useState<HTMLElement | null>(null)
  const [applied, setApplied] = useState<TripwireApply | null>(null)

  const [checking, setChecking] = useState(false)
  const [checkResult, setCheckResult] = useState<TripwireCheck | null>(null)
  const [checkProblem, setCheckProblem] = useState<Problem | null>(null)
  /** A core built before the check route: the button stays off with a reason. */
  const [checkMissing, setCheckMissing] = useState(false)
  /** Set when the marks were written but the branch is not checked out yet. */
  const [checkStale, setCheckStale] = useState(false)

  const [launching, setLaunching] = useState(false)
  const [launchProblem, setLaunchProblem] = useState<Problem | null>(null)
  const [launched, setLaunched] = useState<string | null>(null)
  const launchingRef = useRef(false)

  /** One sentence per action for screen readers; the visible panels say the rest. */
  const [announcement, setAnnouncement] = useState('')

  /** The app on screen, so an answer for a previous app is never shown as this one's. */
  const selectedRef = useRef<number | null>(selected)
  const canarySeq = useRef(0)

  useEffect(() => {
    selectedRef.current = selected
  }, [selected])

  // Marks, a check and a patch belong to one app; switching starts clean.
  useEffect(() => {
    setCanaries([])
    setOrigin(null)
    setAiCount(null)
    setAiError(null)
    setCanariesProblem(null)
    setGenerateProblem(null)
    setCheckResult(null)
    setCheckProblem(null)
    setCheckMissing(false)
    setCheckStale(false)
    setApplied(null)
    setLaunchProblem(null)
    setLaunched(null)
    setConfirmRegenerate(false)
    setAnnouncement('')
  }, [selected])

  const loadCanaries = useCallback(async (appId: number) => {
    const mine = ++canarySeq.current
    setLoadingCanaries(true)
    try {
      const list = await api.tripwireCanaries(appId)
      if (mine !== canarySeq.current || appId !== selectedRef.current) return
      const next = canariesOf(list)
      setCanaries(next)
      setCanariesProblem(null)
      // Generate's own answer wins for the set it just wrote; a stored set read
      // on its own takes the origin the core saved with its marks — and when the
      // marks carry none, the screen says nothing rather than guess.
      const stored = next.find((c) => c.origin === 'ai' || c.origin === 'template')?.origin
      setOrigin((current) =>
        current ?? (stored === 'ai' || stored === 'template' ? stored : null),
      )
      // Each mark keeps its own origin, so a stored set counts itself. A set the
      // current generate just wrote keeps that response's count.
      setAiCount((current) => current ?? (next.length === 0 ? null : next.filter((c) => c.origin === 'ai').length))
    } catch (e) {
      if (mine !== canarySeq.current || appId !== selectedRef.current) return
      const problem = readProblem(e)
      setCanaries([])
      setCanariesProblem(problem)
      // A core without the canaries route has no check route either.
      if (problem.unavailable) setCheckMissing(true)
    } finally {
      if (mine === canarySeq.current) setLoadingCanaries(false)
    }
  }, [])

  useEffect(() => {
    if (selected === null || status !== 'online') {
      setLoadingCanaries(false)
      return
    }
    void loadCanaries(selected)
  }, [selected, status, loadCanaries])

  async function generate(regenerate: boolean) {
    if (selected === null || generating) return
    const appId = selected
    setConfirmRegenerate(false)
    setGenerating(true)
    setGenerateProblem(null)
    setAnnouncement(regenerate ? 'Writing a new set of marks.' : 'Writing marks for this app.')
    try {
      const res = await api.tripwireGenerate(appId, {
        regenerate: regenerate || undefined,
        consent: aiConsent,
      })
      if (appId !== selectedRef.current) return
      const next = canariesOf(res.canaries)
      setCanaries(next)
      setOrigin(res.origin === 'ai' ? 'ai' : 'template')
      setAiCount(typeof res.aiCount === 'number' ? res.aiCount : null)
      setAiError(res.aiError ? String(res.aiError) : null)
      // A new set makes an old patch, a check and an old hand-off stale.
      setApplied(null)
      setCheckResult(null)
      setCheckProblem(null)
      setCheckStale(false)
      setLaunched(null)
      setLaunchProblem(null)
      setCanariesProblem(null)
      setAnnouncement(
        `${next.length} ${next.length === 1 ? 'mark' : 'marks'} ${regenerate ? 'written' : 'ready'}.`,
      )
    } catch (e) {
      if (appId === selectedRef.current) {
        setGenerateProblem(readProblem(e))
        setAnnouncement('Writing marks failed.')
      }
    } finally {
      setGenerating(false)
    }
  }

  async function runCheck() {
    if (selected === null || checking) return
    const appId = selected
    setChecking(true)
    setCheckProblem(null)
    setAnnouncement(
      hasFolder ? 'Checking your marks. Building your app…' : 'Checking your marks on the live app…',
    )
    try {
      const res = checkOf(await api.tripwireCheck(appId, { build: hasFolder }))
      if (appId !== selectedRef.current) return
      setCheckResult(res)
      setCheckMissing(false)
      // The core persists each mark's status; a refetch shows what it stored.
      void loadCanaries(appId)
      setAnnouncement(
        res.ran
          ? `${res.shipped} of ${res.total} marks ship.`
          : `The check could not run: ${res.reason || 'no reason given.'}`,
      )
    } catch (e) {
      if (appId !== selectedRef.current) return
      const problem = readProblem(e)
      if (problem.unavailable) {
        // Not a failure of the app: this core has no check route. Say so once.
        setCheckMissing(true)
        setAnnouncement('This core build cannot measure marks yet.')
      } else {
        setCheckProblem(problem)
        setAnnouncement(`The check failed: ${problem.message}`)
      }
    } finally {
      if (appId === selectedRef.current) setChecking(false)
    }
  }

  async function inject(
    picked: { agent: 'claude' | 'codex' | 'opencode'; model: string },
  ) {
    if (selected === null || launchingRef.current || canaries.length === 0) return
    const appId = selected
    launchingRef.current = true
    setLaunching(true)
    setLaunchProblem(null)
    setLaunched(null)
    try {
      const res = await api.agentLaunchProtections(appId, ['T-canaries'], picked.agent, picked.model)
      if (appId !== selectedRef.current) return
      if (!res.launched) {
        setLaunchProblem({
          message: 'No terminal opened.',
          hint: 'Install a terminal the app can use, then try again. Nothing was written.',
        })
        return
      }
      setChoice(picked)
      setLaunched(`Opened a terminal in ${res.dir || 'the app folder'}.`)
      // The agent edits the tree from here on, so a count measured before it
      // started is no longer this app's count. Check again when it is done.
      setCheckResult(null)
      setCheckProblem(null)
      setCheckStale(false)
      setAnnouncement('Handed your marks to your agent.')
    } catch (e) {
      if (appId === selectedRef.current) {
        setLaunchProblem(readProblem(e))
        setAnnouncement('The agent could not be started.')
      }
    } finally {
      launchingRef.current = false
      setLaunching(false)
    }
  }

  const hasCanaries = canaries.length > 0
  const appName = app?.name ?? 'this app'
  const checkedByValue = new Map<string, MarkCheck>(
    (checkResult?.marks ?? []).map((m) => [m.value, m]),
  )
  const shipped = checkResult?.shipped ?? 0
  const total = checkResult?.total ?? 0

  if (apps.length === 0) {
    return (
      <Card className="py-10 text-center">
        <CardTitle className="text-base">Nothing to mark yet</CardTitle>
        <CardBody className="mx-auto mt-2 max-w-md">
          Add an app on the Apps screen first — a source folder so the marks can go into the code, or
          a link so they travel on the wire.
        </CardBody>
      </Card>
    )
  }

  return (
    <>
      <p role="status" className="sr-only">
        {announcement}
      </p>

      <div className="space-y-5">
        {/* ---------------------------------------------------------- step 1 */}
        <StepCard
          step={1}
          title="Make marks"
          description="Sentinel reads your app and writes marks that look like its own text, data and code."
          done={hasCanaries}
          action={
            <Button
              variant="primary"
              onClick={() => {
                if (hasCanaries) setConfirmRegenerate(true)
                else void generate(false)
              }}
              disabled={status !== 'online' || selected === null || generating}
              loading={generating}
              title={
                hasCanaries
                  ? 'Write a new set; the old marks stay decodable but leave Witness and Maze'
                  : `Write marks for ${appName}`
              }
            >
              {generating ? 'Writing…' : hasCanaries ? 'Regenerate' : 'Generate marks'}
            </Button>
          }
        >
          {loadingCanaries && (
            <p role="status" className="text-sm text-ash">
              Reading marks…
            </p>
          )}

          {!loadingCanaries && canariesProblem && <ErrorNote error={canariesProblem} />}
          {generateProblem && <ErrorNote error={generateProblem} />}

          {!loadingCanaries && !canariesProblem && !hasCanaries && !generateProblem && (
            <p className="text-sm text-ash">
              {status !== 'online'
                ? 'The core is offline. Start it with make dev, then generate marks.'
                : `No marks for ${appName} yet. Generate a set — twelve is the default.`}
            </p>
          )}

          {hasCanaries && (
            <p className="mt-3 flex flex-wrap items-center gap-2 text-xs text-ash">
              <Badge tone={aiCount !== null && aiCount > 0 ? 'gold' : 'ash'}>
                {aiCount !== null && aiCount > 0
                  ? `${aiCount} of ${canaries.length} written by AI from your app`
                  : origin === 'ai'
                    ? 'Made by AI from your app'
                    : 'Made from templates'}
              </Badge>
              {aiError !== null && <span>{consentHint(aiError)}</span>}
            </p>
          )}
        </StepCard>

        {/* ---------------------------------------------------------- step 2 */}
        <StepCard
          step={2}
          title="Your marks"
          description="Each mark is a value that has to appear in the copy exactly. Where it goes is the spot an agent reading your app will pick it up from."
          done={hasCanaries}
          action={
            hasCanaries ? (
              <Badge tone="ash">
                {canaries.length} {canaries.length === 1 ? 'mark' : 'marks'}
              </Badge>
            ) : undefined
          }
        >
          {!hasCanaries ? (
            <p className="text-sm text-ash">Generate marks in step 1 and they are listed here.</p>
          ) : (
            <>
              <MarksTable canaries={canaries} appName={appName} checked={checkedByValue} />

              {checkResult && checkResult.ran && (
                <p className="mt-3 text-sm text-ivory">
                  <span className="font-semibold text-gold">
                    {shipped} of {total}
                  </span>{' '}
                  {total === 1 ? 'mark ships' : 'marks ship'} in{' '}
                  {checkResult.mode === 'live'
                    ? 'your live app'
                    : checkResult.mode === 'source'
                      ? 'your source (no build ran)'
                      : 'your build'}
                  .
                </p>
              )}
              {checkResult && !checkResult.ran && (
                <p className="mt-3 text-sm text-amber">
                  No number to show: {checkResult.reason || 'the check could not run.'}
                </p>
              )}
            </>
          )}
        </StepCard>

        {/* ---------------------------------------------------------- step 3 */}
        <StepCard
          step={3}
          title="Put them in your app"
          description="Your agent places every mark where it ships. Sentinel can place the code, style and page-tag marks itself."
          done={Boolean(applied) || launched !== null}
          action={
            <div className="flex flex-col items-end gap-1">
              <div className="flex flex-wrap items-center justify-end gap-2">
                <AgentLaunchButton
                  agents={agents}
                  choice={choice}
                  variant="primary"
                  label="Inject with your agent"
                  pickerLabel="Change the agent and model for your marks"
                  disabled={
                    status !== 'online' || !hasCanaries || !hasFolder || launching
                  }
                  onChoice={setChoice}
                  onLaunch={(c) => void inject(c)}
                />
                <Button
                  variant="secondary"
                  onClick={(e) => {
                    setApplyTrigger(e.currentTarget)
                    setApplyOpen(true)
                  }}
                  disabled={status !== 'online' || !hasCanaries || !hasFolder}
                  title={
                    !hasCanaries
                      ? 'Generate marks first'
                      : !hasFolder
                        ? 'Add the source folder on Apps to put marks in the code'
                        : 'Preview the patch Sentinel writes, then commit it on a branch'
                  }
                >
                  Apply automatically
                </Button>
              </div>
              {!hasFolder && (
                <p className="text-[11px] text-ash">
                  Add the source folder on Apps to put marks in the code.
                </p>
              )}
              {launching && (
                <p role="status" className="text-[11px] text-ash">
                  Opening a terminal…
                </p>
              )}
              {launched && (
                <p role="status" className="text-[11px] text-verdigris">
                  {launched}
                </p>
              )}
            </div>
          }
        >
          {!hasCanaries && (
            <p className="text-sm text-ash">Generate marks first; there is nothing to place yet.</p>
          )}

          {hasCanaries && (
            <div className="space-y-3">
              <p className="text-xs leading-relaxed text-ash">
                <span className="text-ivory">Apply automatically</span> covers {AUTO_KINDS} The rest
                needs your agent.
              </p>

              {launchProblem && <ErrorNote error={launchProblem} />}

              {applied && (
                <div
                  role="status"
                  className="rounded-md border border-verdigris/40 bg-void px-4 py-3"
                >
                  <p className="text-sm text-verdigris">
                    {applied.branch ? (
                      <>
                        Patch committed on branch{' '}
                        <span className="font-mono text-ivory">{applied.branch}</span>. You are back
                        on <span className="font-mono text-ivory">{applied.from ?? 'your branch'}</span>.
                      </>
                    ) : (
                      <>
                        Patch written to{' '}
                        <span className="font-mono text-ivory">{applied.path || 'your app'}</span>.
                      </>
                    )}
                  </p>
                  {applied.branch && (
                    <p className="mt-1 flex flex-wrap items-center gap-2 text-sm text-ash">
                      <span>Review it with</span>
                      <code className="rounded border border-seam bg-void px-2 py-0.5 font-mono text-[11px] text-ivory">
                        git diff {applied.from ?? '<branch>'}..{applied.branch}
                      </code>
                      <span>then merge or delete it.</span>
                    </p>
                  )}
                </div>
              )}

              <div className="border-t border-seam/60 pt-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h3 className="text-[12px] font-medium text-ivory">Check</h3>
                    <p className="mt-0.5 max-w-[60ch] text-[11px] leading-snug text-ash">
                      {hasFolder
                        ? 'Builds your app and looks for every mark in what ships. Nothing leaves this machine.'
                        : 'Fetches your live app and looks for every mark in what it hands out.'}
                    </p>
                  </div>
                  <Button
                    variant="secondary"
                    onClick={() => void runCheck()}
                    disabled={status !== 'online' || !hasCanaries || checking || checkMissing}
                    loading={checking}
                    title={
                      checkMissing
                        ? 'This core build has no check route'
                        : !hasCanaries
                          ? 'Generate marks first'
                          : 'Measure which marks ship'
                    }
                  >
                    {checking ? (hasFolder ? 'Building your app…' : 'Fetching your app…') : 'Check'}
                  </Button>
                </div>
                {checkMissing && (
                  <p className="mt-2 text-[11px] text-ash">
                    This core build has no check route yet, so the marks cannot be measured.
                  </p>
                )}
                {checkStale && applied?.branch && (
                  <p className="mt-2 text-[11px] text-amber">
                    Merge or check out{' '}
                    <span className="font-mono text-ivory">{applied.branch}</span> before Check —
                    Check builds the folder as it is now.
                  </p>
                )}
                {checkProblem && (
                  <div className="mt-2">
                    <ErrorNote error={checkProblem} />
                  </div>
                )}
                {checkResult && !checkResult.ran && (
                  <p className="mt-2 text-[11px] text-amber">
                    {checkResult.reason || 'The check could not run.'}
                    {checkResult.command ? (
                      <span className="ml-1 font-mono text-ash">{checkResult.command}</span>
                    ) : null}
                  </p>
                )}
              </div>
            </div>
          )}
        </StepCard>

        <DecodeSection onAnnounce={setAnnouncement} />
      </div>

      <ConfirmDialog
        open={confirmRegenerate}
        onOpenChange={setConfirmRegenerate}
        title="Replace these marks?"
        description={
          <>
            New marks are written for {appName}. The {canaries.length} current{' '}
            {canaries.length === 1 ? 'mark stays' : 'marks stay'} decodable for copies already out
            there, but they leave Witness and Maze, and any patch built from the old set must be
            rebuilt.
          </>
        }
        confirmLabel="Regenerate"
        onConfirm={() => void generate(true)}
      />

      <ApplyMarksDialog
        open={applyOpen}
        onOpenChange={setApplyOpen}
        appId={selected ?? 0}
        kindsNote={AUTO_KINDS}
        returnFocus={applyTrigger}
        onApplied={(res) => {
          setApplied(res)
          // A branch leaves the tree as it was: the old count still describes
          // the files Check would read, so it is dropped rather than kept.
          setCheckResult(null)
          setCheckProblem(null)
          setCheckStale(Boolean(res.branch))
          setAnnouncement(
            res.branch
              ? `Patch committed on branch ${res.branch}. Merge or check it out before checking.`
              : `Marks planted in ${res.path || 'your app'}.`,
          )
        }}
      />
    </>
  )
}
