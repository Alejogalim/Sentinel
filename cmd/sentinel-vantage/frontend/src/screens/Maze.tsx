import { useCallback, useEffect, useRef, useState } from 'react'
import {
  api,
  CoreError,
  type MazeBundle,
  type MazeDecoy,
  type MazeProblem,
  type PerimeterOverview,
} from '../lib/api'
import type { AppView } from '../lib/useApps'
import { useAppSelection } from '../lib/appSelection'
import type { CoreStatus } from '../lib/useCore'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody, CardTitle } from '../components/ui/card'
import { copyText } from '../lib/clipboard'
import { cn } from '../lib/utils'
import { dateTime } from '../components/perimeter/format'
import { navigateTo } from '../components/perimeter/nav'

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
      hint: 'Nothing was written to your app and nothing was signed.',
      unavailable: false,
    }
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return {
    message: said || 'The core did not answer.',
    hint: 'Maze runs on the local core at :7710. Nothing was written to your app.',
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
  /** What the connected gateway is serving right now, so authoring starts from facts. */
  const [overview, setOverview] = useState<PerimeterOverview | null>(null)

  const [drafting, setDrafting] = useState(false)
  const [approving, setApproving] = useState(false)
  const [draftProblem, setDraftProblem] = useState<Problem | null>(null)
  const [approveProblem, setApproveProblem] = useState<Problem | null>(null)
  const [loadingStored, setLoadingStored] = useState(false)

  const [bundleApps, setBundleApps] = useState<{ id: number; name: string }[]>([])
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
          // 404 before the first approval; any other failure leaves the stage
          // explanation up, which is still true and promises nothing.
        } finally {
          if (alive && mine === loadSeq.current) setLoadingStored(false)
        }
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

  // What Perimeter serves for this app, from the gateway itself: a signature on
  // disk proves what the core signed, not what the server is handing out.
  useEffect(() => {
    setOverview(null)
    if (selected === null || status !== 'online') return
    let alive = true
    api
      .perimeterOverview(selected)
      .then((next) => {
        if (alive) setOverview(next)
      })
      .catch(() => {
        if (alive) setOverview(null)
      })
    return () => {
      alive = false
    }
  }, [selected, status])

  const appIds = apps.map((a) => a.id).join(',')
  useEffect(() => {
    if (status !== 'online' || apps.length === 0) {
      setBundleApps([])
      return
    }
    let alive = true
    Promise.all(
      apps.map(async (a) => {
        try {
          await api.mazeBundle(a.id)
          return { id: a.id, name: a.name }
        } catch {
          return null
        }
      }),
    ).then((list) => {
      if (alive) setBundleApps(list.filter((x): x is { id: number; name: string } => x !== null))
    })
    return () => {
      alive = false
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status, appIds])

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
  const today = new Date().toISOString().slice(0, 10)
  const stale = Boolean(signed && bundle?.rotation && bundle.rotation < today)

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

      {status === 'online' && selected !== null && (
        <ServingStatus overview={overview} bundle={bundle} />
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

      {apps.length > 0 && selected !== null && (
        <TermsCard
          key={selected}
          app={apps.find((a) => a.id === selected)!}
          onSaved={() => setAnnouncement('Terms saved. Draft a new bundle to write them into the honest files.')}
        />
      )}

      {draftProblem && <ProblemNotice problem={draftProblem} />}
      {approveProblem && <ProblemNotice problem={approveProblem} />}

      {loadingStored && !bundle && (
        <p role="status" className="text-[13px] text-ash">
          Reading the approved bundle…
        </p>
      )}

      {!bundle && !loadingStored && apps.length > 0 && selected !== null && (
        <>
          {bundleApps.some((a) => a.id !== selected) && (
            <section className="mb-5 border bg-transparent">
              <div className="flex flex-wrap items-center gap-3 border-b px-6 py-3">
                <span aria-hidden className="size-2 rounded-full bg-verdigris" />
                <h2 className="text-[13px] font-medium text-ivory">Signed bundles</h2>
                <span className="text-[11px] text-ash-dim">
                  Maze is per app — open one to review what Perimeter serves
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2 p-6">
                {bundleApps
                  .filter((a) => a.id !== selected)
                  .map((a) => (
                    <Button
                      key={a.id}
                      variant="secondary"
                      size="sm"
                      onClick={() => setSelected(a.id)}
                    >
                      {a.name}
                    </Button>
                  ))}
              </div>
            </section>
          )}
        </>
      )}

      {bundle && (
        <div className="space-y-5">
          <BundleStatus
            bundle={bundle}
            signed={signed}
            blocks={blocks.length}
            warns={problems.length - blocks.length}
            files={files.length}
            decoys={decoys.length}
            stale={stale}
            today={today}
          />

          <div className="grid gap-5 lg:grid-cols-[210px_minmax(0,1fr)_320px]">
            <aside className="min-w-0 space-y-5" aria-label="Bundle contents">
              <div>
                <h2 className="mb-2 text-[10px] uppercase tracking-[0.08em] text-ash-dim">
                  Honest files · {files.length}
                </h2>
                {files.length === 0 ? (
                  <p className="text-[12px] leading-snug text-ash">
                    No honest files. Do not approve: nothing here is safe to serve.
                  </p>
                ) : (
                  <ul className="space-y-0.5">
                    {files.map(([name], i) => {
                      const active =
                        (selection?.kind === 'file' && selection.name === name) ||
                        (selection?.kind !== 'decoy' && i === 0 && !selection)
                      return (
                        <li key={name}>
                          <button
                            type="button"
                            onClick={() => setSelection({ kind: 'file', name })}
                            aria-current={active ? 'true' : undefined}
                            className={cn(
                              'flex w-full items-center gap-2 px-2 py-1.5 text-left text-[12px] transition-colors',
                              active
                                ? 'bg-raised/70 text-ivory'
                                : 'text-ash hover:bg-raised/40 hover:text-ivory',
                            )}
                          >
                            <span aria-hidden className="size-1.5 shrink-0 rounded-full bg-verdigris" />
                            <span className="truncate font-mono">{name}</span>
                          </button>
                        </li>
                      )
                    })}
                  </ul>
                )}
              </div>

              <div>
                <h2 className="mb-2 text-[10px] uppercase tracking-[0.08em] text-ash-dim">
                  Decoys · {decoys.length}
                </h2>
                {decoys.length === 0 ? (
                  <p className="text-[12px] leading-snug text-ash">
                    None in this bundle. Every session gets the honest files.
                  </p>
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
                  <CodeView
                    name={activeDecoy.route || 'decoy'}
                    text={activeDecoy.body || 'No body returned for this decoy.'}
                  />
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
                  <CodeView name={activeFile[0]} text={activeFile[1]} />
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
        <p className="mt-4 max-w-2xl text-[12px] leading-snug text-ash">
          Drafting reads the app's licence and route table; it writes nothing into your app.
          Approving signs one bundle and stores it for Perimeter to load.
        </p>
      )}
    </>
  )
}

/** A read-only code panel with a line gutter, like a file in review. */
function CodeView({ name, text }: { name: string; text: string }) {
  const lines = text.replace(/\n$/, '').split('\n')
  return (
    <div className="scroll-thin flex max-h-[480px] overflow-auto">
      <div
        aria-hidden
        className="select-none border-r border-seam/60 px-3 py-4 text-right font-mono text-[11px] leading-[1.7] text-ash-dim"
      >
        {lines.map((_, i) => (
          <div key={i}>{i + 1}</div>
        ))}
      </div>
      <pre
        tabIndex={0}
        aria-label={`${name} contents`}
        className="min-w-0 flex-1 whitespace-pre-wrap break-words p-4 font-mono text-[11px] leading-[1.7] text-ivory"
      >
        {text}
      </pre>
    </div>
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
  stale,
  today,
}: {
  bundle: MazeBundle
  signed: boolean
  blocks: number
  warns: number
  files: number
  decoys: number
  stale: boolean
  today: string
}) {
  return (
    <section className="border bg-transparent" aria-label="Bundle status">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3 p-6">
        <span
          aria-hidden
          className={cn(
            'h-10 w-0.5',
            signed ? (stale ? 'bg-amber' : 'bg-verdigris') : blocks > 0 ? 'bg-ember' : 'bg-amber',
          )}
        />
        <div>
          <div className="text-[13px] font-medium text-ivory">
            {signed
              ? stale
                ? 'Signed — stale'
                : 'Signed'
              : blocks > 0
                ? 'Draft blocked'
                : 'Draft — not signed'}
          </div>
          <div className="mt-1 font-mono text-[11px] text-ash-dim">
            rotation {bundle.rotation || 'not set'} · v{bundle.v ?? 1}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-4 text-[11px] text-ash">
          <span>{files} honest</span>
          <span>{decoys} decoys</span>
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

      <div className="flex flex-wrap items-center gap-2 border-t px-6 py-2 text-[10px] uppercase tracking-[0.08em]">
        <span className="border border-seam px-2 py-0.5 text-ash-dim">1 · Gate</span>
        <span className="border border-verdigris/40 px-2 py-0.5 text-verdigris">
          2 · Honest · every agent
        </span>
        <span className="border border-ember/40 px-2 py-0.5 text-ember">3 · Decoys · flagged only</span>
      </div>

      {signed && (
        <p className="border-t px-6 py-2 text-[11px] leading-snug text-ash">
          {stale
            ? `Signed for ${bundle.rotation}; today is ${today}. Perimeter keeps serving the last verified bundle until you sign a new one.`
            : 'Perimeter serves this to agent sessions; a human session is never served from it.'}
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

/** The sign-off gate: a checklist of what stands between the draft and signing. */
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
    <Card className={cn('p-6', blocked && 'border-ember/50')}>
      <div className="flex items-center justify-between gap-2">
        <CardTitle>Sign-off gate</CardTitle>
        <Badge tone={blocked ? 'ember' : signed ? 'verdigris' : 'ash'}>
          {blocked ? `${blocks.length} blocking` : signed ? 'signed' : 'ready'}
        </Badge>
      </div>

      <ul className="mt-4 space-y-3">
        {blocks.map((p, i) => (
          <li key={`block-${i}-${p.rule}`} className="flex gap-2.5">
            <span aria-hidden className="mt-0.5 font-mono text-[12px] leading-none text-ember">
              ✕
            </span>
            <div className="min-w-0">
              <p className="text-[12px] leading-snug text-ivory">
                {p.detail || 'The linter gave no detail for this problem.'}
              </p>
              <p className="mt-0.5 break-all font-mono text-[10px] text-ash-dim">
                {[p.field, p.rule].filter(Boolean).join(' · ')}
              </p>
            </div>
          </li>
        ))}

        {warns.map((p, i) => (
          <li key={`warn-${i}-${p.rule}`} className="flex gap-2.5">
            <span aria-hidden className="mt-0.5 font-mono text-[12px] leading-none text-amber">
              !
            </span>
            <div className="min-w-0">
              <p className="text-[12px] leading-snug text-ash">
                {p.detail || 'The linter gave no detail for this warning.'}
              </p>
              <p className="mt-0.5 break-all font-mono text-[10px] text-ash-dim">
                {[p.field, p.rule].filter(Boolean).join(' · ')}
              </p>
            </div>
          </li>
        ))}

        {problems.length === 0 && (
          <li className="flex gap-2.5">
            <span aria-hidden className="mt-0.5 font-mono text-[12px] leading-none text-verdigris">
              ✓
            </span>
            <div className="min-w-0">
              <p className="text-[12px] leading-snug text-ivory">No blocking problems</p>
              <p className="mt-0.5 text-[11px] leading-snug text-ash-dim">
                {signed
                  ? 'The linter ran when this bundle was signed. Reading a stored bundle does not re-run it.'
                  : "The linter ran on this draft. That is this build's rules passing — not a claim that the app is safe."}
              </p>
            </div>
          </li>
        )}
      </ul>

      {warns.length > 0 && !blocked && (
        <p className="mt-3 text-[11px] leading-snug text-ash-dim">
          Warnings do not stop approval. Read them before you sign.
        </p>
      )}

      <div className="mt-5 border-t pt-4">
        <Button
          type="button"
          variant={blockedReason === null ? 'primary' : 'secondary'}
          className="w-full"
          onClick={onApprove}
          disabled={blockedReason !== null || approving}
          aria-describedby={blockedReason ? 'maze-approve-why' : undefined}
        >
          {approving ? 'Signing…' : signed ? 'Signed' : 'Approve & sign'}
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

function ServingStatus({
  overview,
  bundle,
}: {
  overview: PerimeterOverview | null
  bundle: MazeBundle | null
}) {
  if (overview === null) {
    return (
      <p role="status" className="mb-5 text-[12px] text-ash">
        Reading what Perimeter is serving…
      </p>
    )
  }

  if (!overview.connected || !overview.status) {
    return (
      <p className="mb-5 border-l-2 border-ash/50 pl-3 text-[12px] leading-[1.55] text-ash">
        Perimeter is not connected for this app, so no bundle is being served yet. Set it up in{' '}
        <button
          type="button"
          onClick={() => navigateTo('live', 'perimeter')}
          className="text-gold underline decoration-gold/50 underline-offset-2 hover:decoration-gold"
        >
          Live → Perimeter
        </button>
        .
      </p>
    )
  }

  const served = overview.status.bundle
  const ours = bundle?.rotation ?? ''
  const signed = served.signedAt ? dateTime(served.signedAt) : 'an unknown date'
  const older = Boolean(ours && served.rotation && ours > served.rotation)

  if (older) {
    return (
      <p role="status" className="mb-5 border-l-2 border-amber pl-3 text-[12px] leading-[1.55] text-amber">
        Perimeter serves an older bundle (rotation {served.rotation}, signed {signed}) — sign a new
        one here, then restart the gateway.
      </p>
    )
  }

  if (served.source === 'honest-only') {
    return (
      <p className="mb-5 border-l-2 border-ash/50 pl-3 text-[12px] leading-[1.55] text-ash">
        Perimeter is serving the honest notices only — no signed bundle is loaded.
      </p>
    )
  }

  const same = Boolean(ours && served.rotation && ours === served.rotation)
  return (
    <p className="mb-5 border-l-2 border-verdigris pl-3 text-[12px] leading-[1.55] text-ash">
      {same ? 'Perimeter is serving this bundle' : `Perimeter is serving rotation ${served.rotation || 'unknown'}`}
      , signed {signed}
      {served.verified ? '' : ' · the signature did not verify'} · {served.decoys} decoys
    </p>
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

/**
 * The terms Maze writes into AGENTS.md and llms.txt: the licence and a real
 * address to ask for permission. They live on the app, so they survive a
 * re-draft, and a bundle made before the change has to be re-drafted to carry
 * them — the card says so instead of pretending.
 */
function TermsCard({ app, onSaved }: { app: AppView; onSaved: () => void }) {
  const [license, setLicense] = useState(app.license ?? '')
  const [contact, setContact] = useState(app.contact ?? '')
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)

  async function save() {
    setBusy(true)
    setProblem(null)
    setSaved(false)
    try {
      await api.updateApp(app.id, { license: license.trim(), contact: contact.trim() })
      setSaved(true)
      onSaved()
    } catch (e) {
      setProblem((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const inputClass =
    'h-9 w-full rounded-md border border-ash/40 bg-void px-3 text-[13px] text-ivory placeholder:text-ash disabled:opacity-60'

  return (
    <Card className="mb-5 p-6">
      <CardTitle>Terms for agents</CardTitle>
      <CardBody className="mt-2 max-w-3xl space-y-3">
        <p>
          These two lines go into the <code className="font-mono text-ivory">AGENTS.md</code> and{' '}
          <code className="font-mono text-ivory">llms.txt</code> files Maze serves to agents: your
          terms of use, and a real address to ask for permission. Left empty, the files say so
          plainly instead of inventing an owner.
        </p>
        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="maze-license" className="mb-1.5 block text-[12px] font-medium text-ash">
              Licence
            </label>
            <input
              id="maze-license"
              className={inputClass}
              value={license}
              onChange={(e) => setLicense(e.target.value)}
              placeholder="All rights reserved."
              disabled={busy}
            />
          </div>
          <div>
            <label htmlFor="maze-contact" className="mb-1.5 block text-[12px] font-medium text-ash">
              Permission contact
            </label>
            <input
              id="maze-contact"
              className={inputClass}
              value={contact}
              onChange={(e) => setContact(e.target.value)}
              placeholder="owner@yourdomain.example"
              disabled={busy}
            />
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <Button variant="secondary" onClick={() => void save()} loading={busy} disabled={busy}>
            Save terms
          </Button>
          {saved && <span className="text-[12px] text-verdigris">Saved. The next bundle will carry them.</span>}
          {problem && <span className="text-[12px] text-ember">{problem}</span>}
        </div>
      </CardBody>
    </Card>
  )
}
