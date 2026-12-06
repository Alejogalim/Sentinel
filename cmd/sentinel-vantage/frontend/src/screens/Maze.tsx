import { useCallback, useEffect, useRef, useState } from 'react'
import {
  api,
  CoreError,
  type MazeBundle,
  type MazeDecoy,
  type MazeProblem,
  type MazeStats,
} from '../lib/api'
import type { AppView } from '../lib/useApps'
import { useAppSelection } from '../lib/appSelection'
import type { CoreStatus } from '../lib/useCore'
import { ChevronDown } from 'lucide-react'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody, CardTitle } from '../components/ui/card'
import { copyText } from '../lib/clipboard'
import { cn } from '../lib/utils'

/** The honest files in the order they are generated; anything else sorts after. */
const FILE_ORDER = ['AGENTS.md', 'llms.txt', 'robots.txt']

type Problem = { message: string; hint: string; unavailable: boolean }

/**
 * The core answers {"error": "..."}, which lib/api turns into a CoreError.
 * A core built before the Maze routes is a normal state while the Go side
 * lands, so 404 and 501 become a plain sentence instead of an error page.
 */
function readProblem(e: unknown): Problem {
  if (e instanceof CoreError) {
    const said = e.message.trim()
    if (e.status === 404 || e.status === 501) {
      return {
        message: 'This core build has no Maze routes yet.',
        hint: 'Drafting and signing start working once the Go side ships them. Nothing was written to your app.',
        unavailable: true,
      }
    }
    return {
      message: said || `The core answered ${e.status}.`,
      hint: 'Nothing was written to your app and nothing was signed. Try again; if it keeps failing, the core log on :7710 has the reason.',
      unavailable: false,
    }
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return {
    message: said || 'The core did not answer.',
    hint: 'Maze runs on the local core at :7710. Start it with make dev and try again. Nothing was written to your app.',
    unavailable: false,
  }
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
      severity: p.severity === 'warn' ? 'warn' : 'block',
    } satisfies MazeProblem
  })
}

function filesOf(b: MazeBundle | null): [string, string][] {
  if (!b || !b.files || typeof b.files !== 'object') return []
  const entries = Object.entries(b.files).filter(
    (entry): entry is [string, string] => typeof entry[1] === 'string',
  )
  return entries.sort(([a], [b2]) => {
    const ia = FILE_ORDER.indexOf(a)
    const ib = FILE_ORDER.indexOf(b2)
    if (ia !== -1 || ib !== -1) return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib)
    return a.localeCompare(b2)
  })
}

function decoysOf(b: MazeBundle | null): MazeDecoy[] {
  return b && Array.isArray(b.decoys) ? b.decoys.filter((d) => d && typeof d === 'object') : []
}

function shortSignature(sig: string) {
  return sig.length > 34 ? `${sig.slice(0, 20)}…${sig.slice(-10)}` : sig
}

/** File names are the only user-visible thing in an id; keep it a safe token. */
export function Maze({ apps, status }: { apps: AppView[]; status: CoreStatus }) {
  const { selectedId: selected, setSelectedId: setSelected } = useAppSelection()
  const [bundle, setBundle] = useState<MazeBundle | null>(null)
  const [problems, setProblems] = useState<MazeProblem[]>([])
  /** True only after this core has signed a bundle; a draft is never signed. */
  const [signed, setSigned] = useState(false)
  const [stats, setStats] = useState<MazeStats | null>(null)

  const [drafting, setDrafting] = useState(false)
  const [approving, setApproving] = useState(false)
  const [draftProblem, setDraftProblem] = useState<Problem | null>(null)
  const [approveProblem, setApproveProblem] = useState<Problem | null>(null)
  const [loadingStored, setLoadingStored] = useState(false)

  const [selection, setSelection] = useState<
    { kind: 'file'; name: string } | { kind: 'decoy'; index: number } | null
  >(null)
  /** One sentence per action for screen readers; the visible panels say the rest. */
  const [announcement, setAnnouncement] = useState('')

  /** The app on screen, so an answer for a previous app is never shown as this one's. */
  const selectedRef = useRef<number | null>(selected)
  /** A draft on screen must survive a core blip; only a fresh store read sets it. */
  const bundleRef = useRef<MazeBundle | null>(null)
  const loadSeq = useRef(0)

  useEffect(() => {
    selectedRef.current = selected
  }, [selected])

  useEffect(() => {
    bundleRef.current = bundle
  }, [bundle])

  // A draft, its linter verdict and its signature belong to one app.
  useEffect(() => {
    bundleRef.current = null
    setBundle(null)
    setProblems([])
    setSigned(false)
    setDraftProblem(null)
    setApproveProblem(null)
    setSelection(null)
    setAnnouncement('')
  }, [selected])

  /**
   * Read what the core already stored for this app. A 404 here is the normal
   * "no approval yet" answer, not a failure, and a draft already on screen is
   * never replaced by the stored bundle.
   */
  useEffect(() => {
    setStats(null)
    setDraftProblem(null)
    setApproveProblem(null)
    if (selected === null || status !== 'online') {
      setLoadingStored(false)
      return
    }
    const appId = selected
    const mine = ++loadSeq.current
    let alive = true

    async function load() {
      if (!bundleRef.current) {
        setLoadingStored(true)
        try {
          const stored = await api.mazeBundle(appId)
          if (!alive || mine !== loadSeq.current || bundleRef.current) return
          if (!stored || typeof stored !== 'object') return
          setBundle(stored)
          setSigned(Boolean(stored.signature?.trim()))
          setProblems([])
        } catch {
          // 404 before the first approval; any other failure leaves the two-tier
          // explanation up, which is still true and promises nothing.
        } finally {
          if (alive && mine === loadSeq.current) setLoadingStored(false)
        }
      }

      try {
        const counters = await api.mazeStats(appId)
        if (!alive || mine !== loadSeq.current) return
        setStats(counters)
      } catch {
        // No stats route (or not ready): hide the counter rather than show 0.
        if (alive && mine === loadSeq.current) setStats(null)
      }
    }

    void load()
    return () => {
      alive = false
      loadSeq.current++
    }
  }, [selected, status])

  const generateDraft = useCallback(async () => {
    if (selected === null || drafting) return
    const appId = selected
    const name = apps.find((a) => a.id === appId)?.name ?? 'the app'
    setDrafting(true)
    setDraftProblem(null)
    setApproveProblem(null)
    setAnnouncement(`Drafting the honest files and decoys for ${name}…`)
    try {
      const res = await api.mazeDraft(appId)
      if (appId !== selectedRef.current) return
      const next = res?.bundle
      if (!next || typeof next !== 'object') {
        const problem = {
          message: 'The core answered without a bundle.',
          hint: 'Nothing was written to your app. Try drafting again.',
          unavailable: false,
        }
        setDraftProblem(problem)
        setAnnouncement(`Draft failed: ${problem.message}`)
        return
      }
      const found = normaliseProblems(res.problems)
      setBundle(next)
      setProblems(found)
      setSigned(false)
      setSelection(null)
      const blocks = found.filter((p) => p.severity === 'block').length
      setAnnouncement(
        blocks > 0
          ? `Draft ready. ${blocks} blocking ${blocks === 1 ? 'problem stops' : 'problems stop'} approval.`
          : 'Draft ready. The linter found no blocking problems.',
      )
    } catch (e) {
      if (appId !== selectedRef.current) return
      const problem = readProblem(e)
      setDraftProblem(problem)
      setAnnouncement(`Draft failed: ${problem.message}`)
    } finally {
      setDrafting(false)
    }
  }, [apps, drafting, selected])

  const approve = useCallback(async () => {
    if (selected === null || approving) return
    const appId = selected
    setApproving(true)
    setApproveProblem(null)
    setAnnouncement('Signing the bundle…')
    try {
      const res = await api.mazeApprove(appId)
      if (appId !== selectedRef.current) return
      const next = res?.bundle
      if (!next || typeof next !== 'object') {
        const problem = {
          message: 'The core answered without a bundle.',
          hint: 'Nothing was signed. Try approving again.',
          unavailable: false,
        }
        setApproveProblem(problem)
        setAnnouncement(`Approval failed: ${problem.message}`)
        return
      }
      setBundle(next)
      setProblems(normaliseProblems(res.problems))
      setSigned(Boolean(res.approved))
      if (res.approved) {
        setAnnouncement(
          `Approved. The bundle is signed for rotation ${next.rotation} and ready for Perimeter.`,
        )
      } else {
        setApproveProblem({
          message: 'The core did not approve this bundle.',
          hint: 'The linter verdict on the right is what the core returned. Nothing was signed.',
          unavailable: false,
        })
        setAnnouncement('The core did not approve this bundle. Nothing was signed.')
      }
    } catch (e) {
      if (appId !== selectedRef.current) return
      // A blocked approval answers 422 with the verdict; keep it on screen.
      const body = e instanceof CoreError ? (e.body as { problems?: unknown } | undefined) : undefined
      const verdict = normaliseProblems(body?.problems)
      if (verdict.length > 0) setProblems(verdict)
      const problem = readProblem(e)
      setApproveProblem(problem)
      setAnnouncement(`Approval failed: ${problem.message}`)
    } finally {
      setApproving(false)
    }
  }, [approving, selected])

  const app = apps.find((a) => a.id === selected)
  const files = filesOf(bundle)
  const decoys = decoysOf(bundle)
  const blocks = problems.filter((p) => p.severity === 'block')
  const activeFile =
    selection?.kind === 'file'
      ? files.find(([name]) => name === selection.name) ?? files[0] ?? null
      : files[0] ?? null
  const activeDecoy = selection?.kind === 'decoy' ? decoys[selection.index] ?? null : null
  const showingDecoy = Boolean(activeDecoy)
  const unavailable = Boolean(draftProblem?.unavailable || approveProblem?.unavailable)

  const draftBlockedReason =
    status !== 'online'
      ? 'The core is offline, so nothing can be drafted or signed.'
      : selected === null
        ? apps.length === 0
          ? 'Add an app first — Maze files belong to one.'
          : 'Pick an app above.'
        : unavailable
          ? 'This core build has no Maze routes yet.'
          : null

  // Approval needs a draft, no blocking problem, and no signature already on it.
  const approveBlockedReason = signed
    ? `This bundle is already signed for rotation ${bundle?.rotation ?? 'this rotation'}. Generate a draft to change it.`
    : status !== 'online'
      ? 'The core is offline, so nothing can be signed.'
      : !bundle
        ? 'Generate a draft before approving.'
        : files.length === 0
          ? 'This bundle has no honest files, so there is nothing to approve.'
          : blocks.length > 0
            ? 'Approve stays off while a blocking problem stands.'
            : approveProblem?.unavailable
              ? 'This core build has no Maze routes yet.'
              : null

  return (
    <>
      <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
        <p className="max-w-xl text-[13px] leading-[1.55] text-ash">
          Agents get the truth first; only a session that has already misbehaved gets a decoy.
        </p>
        <div className="flex flex-col items-end gap-1.5">
          <Button
            type="button"
            variant="primary"
            onClick={() => void generateDraft()}
            disabled={status !== 'online' || selected === null || drafting || unavailable}
            aria-describedby={draftBlockedReason ? 'maze-draft-why' : undefined}
          >
            {drafting ? 'Generating draft…' : 'Generate draft'}
          </Button>
          {draftBlockedReason && (
            <p id="maze-draft-why" className="max-w-[240px] text-right text-[11px] text-ash">
              {draftBlockedReason}
            </p>
          )}
        </div>
      </div>

      <p role="status" className="sr-only">
        {announcement}
      </p>

      {status !== 'online' && (
        <div className="mb-5 border border-gold/40 px-6 py-4 text-[13px] text-ash">
          <span className="font-medium text-ivory">Vantage core is not running.</span> Drafts are
          built, linted and signed by the core on{' '}
          <code className="font-mono text-ivory">:7710</code>; start it with{' '}
          <code className="font-mono text-ivory">make dev</code> and this screen fills in.
        </div>
      )}

      {apps.length === 0 && (
        <Card className="py-10 text-center">
          <CardTitle className="text-base">Nothing to write for yet</CardTitle>
          <CardBody className="mx-auto mt-2 max-w-[46ch]">
            Add an app on the Apps screen first. Maze files and decoys are written per app, because
            the licence and the fake routes belong to that app.
          </CardBody>
        </Card>
      )}

      {apps.length > 0 && (
        <div className="mb-5 flex flex-wrap gap-2" role="group" aria-label="App to write for">
          {apps.map((a) => (
            <button
              key={a.id}
              type="button"
              aria-pressed={a.id === selected}
              aria-label={`${a.name}, ${a.sideLabel}`}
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
              <span className="ml-2 text-ash">{a.sideLabel}</span>
            </button>
          ))}
        </div>
      )}

      {draftProblem && <ProblemNotice problem={draftProblem} />}
      {approveProblem && <ProblemNotice problem={approveProblem} />}

      {loadingStored && !bundle && (
        <p role="status" className="text-[13px] text-ash">
          Reading the approved bundle…
        </p>
      )}

      {!bundle && !loadingStored && apps.length > 0 && selected !== null && <TwoTiers />}

      {bundle && (
        <div>
          <div className="mb-3 flex flex-wrap items-baseline justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <p className="text-xs text-ash">
                {signed ? 'Signed bundle for ' : 'Draft for '}
                <span className="text-ivory">{app?.name ?? bundle.app ?? 'this app'}</span>
              </p>
              {!signed && blocks.length > 0 && <Badge tone="ember">blocked</Badge>}
            </div>
            <p className="font-mono text-[11px] text-ash">
              v{bundle.v ?? 1} · rotation {bundle.rotation || 'not set'}
            </p>
          </div>

          {signed && (
            <div className="mb-5 rounded-lg border border-verdigris/40 bg-basalt px-4 py-3">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone="verdigris">Approved</Badge>
                <p className="text-sm text-verdigris">
                  Signed for rotation {bundle.rotation || 'this rotation'}
                </p>
              </div>

              <div className="mt-2 flex flex-wrap items-center gap-2 rounded border border-seam bg-void/60 px-3 py-2">
                <span className="text-[10px] uppercase tracking-widest text-ash">Signature</span>
                {bundle.signature?.trim() ? (
                  <>
                    <code
                      className="min-w-0 flex-1 truncate font-mono text-[11px] text-ivory"
                      title={bundle.signature}
                    >
                      {shortSignature(bundle.signature)}
                    </code>
                    <CopyButton text={bundle.signature} label="Copy" srLabel=" bundle signature" />
                  </>
                ) : (
                  <span className="text-[11px] text-ash">
                    The core marked this bundle approved but returned no signature.
                  </span>
                )}
              </div>

              <p className="mt-2 text-xs leading-snug text-ash">
                This is the bundle Perimeter loads for agent sessions; a human session is never
                served from it. The signature proves the bundle came from you — not that the app
                cannot be copied. Content rotates daily so it cannot be learned once and recognised
                forever.
              </p>
            </div>
          )}

          <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_310px]">
            <div className="min-w-0 space-y-6">
              <section aria-labelledby="maze-files">
                <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2">
                  <h2 id="maze-files" className="text-[11px] uppercase tracking-widest text-ash">
                    Honest files · {files.length}
                  </h2>
                  <span className="text-[11px] text-ash">
                    Given to every agent, before any decoy.
                  </span>
                </div>

          <div className="grid gap-5 lg:grid-cols-[210px_minmax(0,1fr)_320px]">
            <aside className="min-w-0 space-y-5" aria-label="Bundle contents">
              <div>
                <h2 className="mb-2 text-[10px] uppercase tracking-[0.08em] text-ash-dim">
                  Honest files · {files.length}
                </h2>
                {files.length === 0 ? (
                  <Card>
                    <h3 className="text-sm font-semibold tracking-wide text-ivory">
                      No files in this bundle
                    </h3>
                    <CardBody className="mt-1">
                      The core returned a bundle without honest files. Do not approve it — nothing
                      here is safe to serve until AGENTS.md, llms.txt and robots.txt exist.
                    </CardBody>
                  </Card>
                ) : (
                  <>
                    <div
                      role="tablist"
                      aria-label="Honest agent files"
                      className="flex flex-wrap gap-1 border-b border-seam pb-2"
                    >
                      {files.map(([name], i) => (
                        <button
                          key={name}
                          type="button"
                          role="tab"
                          id={tabId(name)}
                          aria-selected={name === activeName}
                          aria-controls={panelId(name)}
                          tabIndex={name === activeName ? 0 : -1}
                          onClick={() => setFileTab(name)}
                          onKeyDown={(e) => onTabKey(e, i, files.map(([n]) => n), setFileTab)}
                          className={cn(
                            'rounded-md px-2.5 py-1 font-mono text-[11px] transition-colors',
                            name === activeName
                              ? 'bg-raised font-semibold text-ivory'
                              : 'text-ash hover:bg-raised/60 hover:text-ivory',
                          )}
                        >
                          {name}
                        </button>
                      ))}
                    </div>

                    {activeFile && (
                      <div
                        role="tabpanel"
                        id={panelId(activeFile[0])}
                        aria-labelledby={tabId(activeFile[0])}
                        className="mt-2"
                      >
                        <div className="rounded-md border border-seam bg-void/60">
                          <pre
                            tabIndex={0}
                            className="scroll-thin max-h-[320px] overflow-auto whitespace-pre-wrap break-words p-3 font-mono text-[11px] leading-relaxed text-ivory"
                          >
                            <span aria-hidden className="size-1.5 shrink-0 rounded-full bg-verdigris" />
                            <span className="truncate font-mono">{name}</span>
                          </button>
                        </li>
                      )
                    })}
                  </ul>
                )}
              </section>

              <section aria-labelledby="maze-decoys">
                <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2">
                  <h2 id="maze-decoys" className="text-[11px] uppercase tracking-widest text-ash">
                    Decoys · {decoys.length}
                  </h2>
                  <span className="text-[11px] text-ash">
                    Only for sessions Perimeter has flagged.
                  </span>
                </div>

              <div>
                <h2 className="mb-2 text-[10px] uppercase tracking-[0.08em] text-ash-dim">
                  Decoys · {decoys.length}
                </h2>
                {decoys.length === 0 ? (
                  <Card>
                    <h3 className="text-sm font-semibold tracking-wide text-ivory">
                      No decoys in this bundle
                    </h3>
                    <CardBody className="mt-1">
                      A bundle with no decoys is still valid: every session, flagged or not, gets the
                      same honest files.
                    </CardBody>
                  </Card>
                ) : (
                  <ul className="space-y-0.5">
                    {decoys.map((d, i) => {
                      const active = selection?.kind === 'decoy' && selection.index === i
                      return (
                        <li key={`${d.route}-${i}`}>
                          <button
                            type="button"
                            onClick={() => setSelection({ kind: 'decoy', index: i })}
                            aria-current={active ? 'true' : undefined}
                            className={cn(
                              'flex w-full items-center gap-2 px-2 py-1.5 text-left transition-colors',
                              active
                                ? 'bg-raised/70 text-ivory'
                                : 'text-ash hover:bg-raised/40 hover:text-ivory',
                            )}
                          >
                            <span aria-hidden className="size-1.5 shrink-0 rounded-full bg-ember" />
                            <span className="min-w-0 flex-1 truncate font-mono text-[11px]">
                              {d.route || 'route not named'}
                            </span>
                            <span className="shrink-0 text-[9px] uppercase tracking-wide text-ash-dim">
                              {d.kind || 'decoy'}
                            </span>
                          </button>
                        </li>
                      )
                    })}
                  </ul>
                )}
              </div>
            </aside>

            <div className="min-w-0 border bg-transparent">
              {showingDecoy && activeDecoy ? (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2">
                    <div className="min-w-0">
                      <div className="truncate font-mono text-[12px] text-ivory">
                        {activeDecoy.route || 'route not named'}
                      </div>
                      <div className="text-[10px] uppercase tracking-wide text-ash-dim">
                        decoy · {activeDecoy.kind || 'content'} · flagged sessions only
                      </div>
                    </div>
                    <CopyButton
                      text={activeDecoy.body || ''}
                      label="Copy body"
                      srLabel={` body of ${activeDecoy.route || 'this decoy'}`}
                    />
                  </div>
                  <pre
                    tabIndex={0}
                    aria-label={`${activeDecoy.route || 'decoy'} contents`}
                    className="scroll-thin max-h-[460px] overflow-auto whitespace-pre-wrap break-words p-4 font-mono text-[11px] leading-relaxed text-ivory"
                  >
                    {activeDecoy.body || 'No body returned for this decoy.'}
                  </pre>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-t px-4 py-2">
                    <span className="flex min-w-0 items-baseline gap-2">
                      <span className="text-[10px] uppercase tracking-wide text-ash-dim">Canary</span>
                      <code className="min-w-0 break-all font-mono text-[11px] text-ivory">
                        {activeDecoy.canary || 'none recorded'}
                      </code>
                    </span>
                    {activeDecoy.canary && (
                      <CopyButton
                        text={activeDecoy.canary}
                        label="Copy"
                        srLabel={` canary for ${activeDecoy.route || 'this decoy'}`}
                      />
                    )}
                  </div>
                </>
              ) : activeFile ? (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2">
                    <div className="min-w-0">
                      <div className="truncate font-mono text-[12px] text-ivory">{activeFile[0]}</div>
                      <div className="text-[10px] uppercase tracking-wide text-ash-dim">
                        honest file · every agent · {activeFile[1].length} characters
                      </div>
                    </div>
                    <CopyButton
                      text={activeFile[1]}
                      label="Copy file"
                      srLabel={` contents of ${activeFile[0]}`}
                    />
                  </div>
                  <pre
                    tabIndex={0}
                    aria-label={`${activeFile[0]} contents`}
                    className="scroll-thin max-h-[460px] overflow-auto whitespace-pre-wrap break-words p-4 font-mono text-[11px] leading-relaxed text-ivory"
                  >
                    {activeFile[1]}
                  </pre>
                </>
              ) : (
                <p className="p-6 text-[13px] text-ash">Nothing to show in this bundle.</p>
              )}
            </div>

            <aside className="lg:sticky lg:top-24 lg:self-start" aria-label="Sign-off">
              <LinterPanel
                problems={problems}
                signed={signed}
                approving={approving}
                blockedReason={approveBlockedReason}
                onApprove={() => void approve()}
              />
            </aside>
          </div>

          <p className="text-[11px] leading-snug text-ash-dim">
            The signature proves the bundle came from you — not that the app cannot be copied.
            Content rotates daily so it cannot be learned once and recognised forever.
          </p>
        </div>
      )}

      {!bundle && !loadingStored && apps.length > 0 && selected !== null && (
        <p className="mt-4 max-w-2xl text-xs leading-snug text-ash">
          Drafting reads the app's licence and route table; it writes nothing into your app. Approving
          signs one bundle and stores it for Perimeter to load.
        </p>
      )}
    </>
  )
}

/** The screen's anchor: what is live, for which rotation, and how it is signed. */
function BundleStatus({
  bundle,
  signed,
  blocks,
  warns,
  files,
  decoys,
  stats,
}: {
  bundle: MazeBundle
  signed: boolean
  blocks: number
  warns: number
  files: number
  decoys: number
  stats: MazeStats | null
}) {
  return (
    <section className="border bg-transparent" aria-label="Bundle status">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3 p-6">
        <span
          aria-hidden
          className={cn(
            'h-10 w-0.5',
            signed ? 'bg-verdigris' : blocks > 0 ? 'bg-ember' : 'bg-amber',
          )}
        />
        <div>
          <div className="text-[13px] font-medium text-ivory">
            {signed ? 'Signed' : blocks > 0 ? 'Draft blocked' : 'Draft — not signed'}
          </div>
          <div className="mt-1 font-mono text-[11px] text-ash-dim">
            rotation {bundle.rotation || 'not set'} · v{bundle.v ?? 1}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-4 text-[11px] text-ash">
          <span>{files} honest</span>
          <span>{decoys} decoys</span>
          {stats && Number.isFinite(stats.decoyHits) && (
            <span>{stats.decoyHits} decoy hits</span>
          )}
          {blocks > 0 && <span className="text-ember">{blocks} blocking</span>}
          {warns > 0 && <span className="text-amber">{warns} warnings</span>}
        </div>
        <div className="ml-auto flex min-w-0 items-center gap-2">
          {signed && bundle.signature?.trim() ? (
            <>
              <code
                className="max-w-[220px] truncate font-mono text-[11px] text-ivory"
                title={bundle.signature}
              >
                {shortSignature(bundle.signature)}
              </code>
              <CopyButton text={bundle.signature} label="Copy" srLabel=" bundle signature" />
            </>
          ) : (
            <span className="text-[11px] text-ash-dim">signature —</span>
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 border-t px-6 py-2 text-[10px] uppercase tracking-[0.08em]">
        <span className="text-verdigris">Honest · every agent</span>
        <span className="text-ember">Decoy · flagged only</span>
        <span className="text-ash-dim">Gate · before signing</span>
      </div>

      {signed && (
        <p className="border-t px-6 py-2 text-[11px] leading-snug text-ash">
          Perimeter serves this to agent sessions; a human session is never served from it.
        </p>
      )}
    </section>
  )
}

/** A route-level failure: neutral when the route is missing, ember when it failed. */
function ProblemNotice({ problem }: { problem: Problem }) {
  if (problem.unavailable) {
    return (
      <div className="mb-5 rounded-md border border-seam bg-basalt px-4 py-3 text-sm text-ash">
        <span className="font-medium text-ivory">{problem.message}</span> {problem.hint}
      </div>
    )
  }
  return (
    <div role="alert" className="mb-5 rounded-md border border-ember/40 bg-basalt px-4 py-3">
      <p className="text-sm text-ember">{problem.message}</p>
      <p className="mt-1 text-xs text-ash">{problem.hint}</p>
    </div>
  )
}

/** The demo number: requests Maze answered with decoys instead of the real app. */
function Counter({ stats }: { stats: MazeStats }) {
  // A missing or malformed count is hidden, never rendered as a convincing 0.
  const hits = Number.isFinite(stats.decoyHits) ? stats.decoyHits : null
  const agents = Number.isFinite(stats.agentRequests) ? stats.agentRequests : null
  const humans = Number.isFinite(stats.humanRequests) ? stats.humanRequests : null
  if (hits === null) return null
  return (
    <section
      aria-labelledby="maze-counter"
      className="mb-5 rounded-lg border border-seam bg-basalt/80 px-4 py-3"
    >
      <h2 id="maze-counter" className="text-[10px] uppercase tracking-widest text-ash">
        Absorbed requests
      </h2>
      <p className="mt-1 text-sm text-ivory">
        Maze absorbed{' '}
        <span className="font-display text-lg text-gold">{hits.toLocaleString()}</span>{' '}
        {hits === 1 ? 'agent request' : 'agent requests'}.
      </p>
      <p className="mt-1 text-[11px] text-ash">
        Decoys answered them instead of the app.
        {agents !== null && humans !== null && (
          <>
            {' '}
            From {agents.toLocaleString()} agent and {humans.toLocaleString()} human requests the
            core has counted.
          </>
        )}{' '}
        Measured, not estimated.
      </p>
    </section>
  )
}

/** What a blocked draft looks like: ember, named severity, and no way to approve. */
function LinterPanel({
  problems,
  signed,
  approving,
  blockedReason,
  onApprove,
}: {
  problems: MazeProblem[]
  signed: boolean
  approving: boolean
  blockedReason: string | null
  onApprove: () => void
}) {
  const blocks = problems.filter((p) => p.severity === 'block')
  const warns = problems.filter((p) => p.severity !== 'block')
  const blocked = blocks.length > 0

  return (
    <Card className={cn(blocked && 'border-ember/50')}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <CardTitle>Policy linter</CardTitle>
        {blocked ? (
          <Badge tone="ember">
            {blocks.length} block{blocks.length === 1 ? '' : 's'}
          </Badge>
        ) : signed ? (
          <Badge tone="verdigris">signed</Badge>
        ) : (
          <Badge tone="ash">not approved</Badge>
        )}
      </div>

      {blocked && (
        <>
          <p className="mt-2 text-xs leading-snug text-ember">
            This draft cannot be approved until{' '}
            {blocks.length === 1 ? 'this blocking problem is' : `all ${blocks.length} blocking problems are`}{' '}
            fixed. Nothing has been signed.
          </p>
          <ul className="mt-3 space-y-2">
            {blocks.map((p, i) => (
              <li
                key={`block-${i}-${p.rule}`}
                className="rounded border border-ember/40 bg-void/60 px-3 py-2"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone="ember">block</Badge>
                  {p.field && (
                    <code className="break-all font-mono text-[11px] text-ivory">{p.field}</code>
                  )}
                </div>
                <p className="mt-1 text-xs leading-snug text-ivory/90">
                  {p.detail || 'The linter gave no detail for this problem.'}
                </p>
                {p.rule && <p className="mt-1 font-mono text-[10px] text-ash">{p.rule}</p>}
              </li>
            ))}
          </ul>
        </>
      )}

      {warns.length > 0 && (
        <div className="mt-3">
          <p className="text-[10px] uppercase tracking-widest text-ash">
            Warnings · {warns.length}
          </p>
          <ul className="mt-1.5 space-y-2">
            {warns.map((p, i) => (
              <li
                key={`warn-${i}-${p.rule}`}
                className="rounded border border-seam bg-void/50 px-3 py-2"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone="ash">warn</Badge>
                  {p.field && <code className="font-mono text-[11px] text-ivory">{p.field}</code>}
                </div>
                <p className="mt-1 text-xs leading-snug text-ash">
                  {p.detail || 'The linter gave no detail for this warning.'}
                </p>
                {p.rule && <p className="mt-1 font-mono text-[10px] text-ash">{p.rule}</p>}
              </li>
            ))}
          </ul>
          <p className="mt-2 text-[11px] leading-snug text-ash">
            Warnings do not stop approval. Read them before you sign.
          </p>
        </div>
      )}

      {problems.length === 0 && !blocked && (
        <p className="mt-2 text-sm leading-snug text-ash">
          {signed
            ? 'Nothing blocks this signed bundle. The linter ran when it was approved; reading the stored bundle does not re-run it.'
            : "The linter found nothing to fix in this draft. That is this build's rules passing — not a claim that the app is safe."}
        </p>
      )}

      <div className="mt-4 pt-3">
        <Button
          type="button"
          variant={blockedReason === null ? 'primary' : 'secondary'}
          className="w-full"
          onClick={onApprove}
          disabled={blockedReason !== null || approving}
          aria-describedby={blockedReason ? 'maze-approve-why' : undefined}
        >
          {approving ? 'Signing…' : signed ? 'Approved' : 'Approve and sign'}
        </Button>
        {blockedReason && (
          <p id="maze-approve-why" className="mt-2 text-[11px] leading-snug text-ash">
            {blockedReason}
          </p>
        )}
      </div>
    </Card>
  )
}

/** The two serving tiers plus the linter gate, as an accent-bar accordion.
    Accent colour carries the tier; the label always says it in words too. */
const TIERS = [
  {
    key: 'honest',
    accent: 'bg-verdigris',
    title: 'Honest tier',
    audience: 'every agent',
    files: ['AGENTS.md', 'llms.txt', 'robots.txt'],
    body: 'State what the app is, who owns it and what may not be done with it. An agent that respects a licence stops here, and that is the outcome worth having.',
  },
  {
    key: 'decoy',
    accent: 'bg-ember',
    title: 'Decoy tier',
    audience: 'flagged sessions only',
    body: 'A session that has already misbehaved finds fake routes, pages or rows whose text carries a canary. It wastes their effort and marks anything it copies. Nothing destructive, nothing hidden from a person reading the same page.',
  },
  {
    key: 'linter',
    accent: 'bg-gold',
    title: 'The linter gate',
    audience: 'before approval',
    body: 'Anything destructive, aimed at credentials, or hidden from a human blocks the draft. You approve only when nothing blocks, and the signed bundle is what Perimeter loads.',
  },
] as const

type TierKey = (typeof TIERS)[number]['key']

function TwoTiers() {
  const [open, setOpen] = useState<TierKey | null>('honest')

  return (
    <section className="rounded-lg bg-panel p-5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-[13px] font-medium text-ivory">
          Two tiers, and only one of them is a trick
        </h2>
        <span className="font-mono text-[11px] text-ash-dim">truth first · trap second</span>
      </div>

      <div className="mt-4">
        {TIERS.map((tier) => {
          const isOpen = open === tier.key
          return (
            <div key={tier.key} className="relative">
              <span aria-hidden className={cn('absolute left-0 top-0 h-full w-0.5', tier.accent)} />
              <button
                type="button"
                aria-expanded={isOpen}
                aria-controls={`tier-${tier.key}`}
                onClick={() => setOpen(isOpen ? null : tier.key)}
                className="flex w-full items-center justify-between gap-3 rounded py-3 pl-4 pr-1 text-left transition-colors hover:bg-raised/30"
              >
                <span className="flex flex-wrap items-center gap-2">
                  <span className="text-[13px] text-ivory">{tier.title}</span>
                  <span className="rounded-full border border-seam px-2 py-0.5 text-[10px] uppercase tracking-wide text-ash">
                    {tier.audience}
                  </span>
                </span>
                <ChevronDown
                  aria-hidden
                  strokeWidth={1.5}
                  className={cn(
                    'size-4 shrink-0 text-ash transition-transform',
                    isOpen && 'rotate-180',
                  )}
                />
              </button>

              {isOpen && (
                <div
                  id={`tier-${tier.key}`}
                  className="pb-4 pl-4 pr-1 [animation:fade-in_140ms_ease-out]"
                >
                  <p className="max-w-[78ch] text-[12px] leading-[1.55] text-ash">{tier.body}</p>
                  {'files' in tier && (
                    <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-[10px] text-ash-dim">
                      {tier.files.map((file) => (
                        <span key={file} className="rounded bg-void/60 px-1.5 py-0.5">
                          {file}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )
        })}
      </div>
    </section>
  )
}

function CopyButton({
  text,
  label,
  srLabel,
}: {
  text: string
  label: string
  srLabel: string
}) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  const timer = useRef<number | undefined>(undefined)

  useEffect(
    () => () => {
      if (timer.current) window.clearTimeout(timer.current)
    },
    [],
  )

  async function copy() {
    const ok = await copyText(text)
    if (timer.current) window.clearTimeout(timer.current)
    setState(ok ? 'copied' : 'failed')
    timer.current = window.setTimeout(() => setState('idle'), 3000)
  }

  return (
    <span className="flex items-center gap-2">
      <Button
        type="button"
        variant="ghost"
        size="sm"
        className="h-7 px-2 text-[11px]"
        onClick={() => void copy()}
      >
        {label}
        <span className="sr-only">{srLabel}</span>
      </Button>
      <span
        role="status"
        aria-live="polite"
        className={cn('text-[11px]', state === 'failed' ? 'text-ember' : 'text-verdigris')}
      >
        {state === 'copied'
          ? 'Copied'
          : state === 'failed'
            ? 'Copy failed — select the text instead.'
            : ''}
      </span>
    </span>
  )
}
