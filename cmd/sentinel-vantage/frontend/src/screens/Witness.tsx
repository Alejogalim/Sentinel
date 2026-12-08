import { useCallback, useEffect, useRef, useState } from 'react'
import { api, CoreError, type VerifyResult, type WitnessBundle, type WitnessView } from '../lib/api'
import type { AppView } from '../lib/useApps'
import { useAppSelection } from '../lib/appSelection'
import type { CoreStatus } from '../lib/useCore'
import { EvidencePanel } from '../components/EvidencePanel'
import { Toaster, type Toast } from '../components/dragnet/Toaster'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody, CardTitle } from '../components/ui/card'
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogTitle } from '../components/ui/dialog'
import { copyText } from '../lib/clipboard'
import { cn } from '../lib/utils'

/** Files are listed up to this many in the bundle dialog; the count stays honest. */
const FILES_SHOWN = 100

type Problem = { message: string; hint: string; unavailable: boolean }

/**
 * The core answers {"error": "..."}, which lib/api turns into a CoreError.
 * A core built before the Witness routes is a normal state this week, so 404 and
 * 501 become a plain sentence instead of an error page.
 */
function readProblem(e: unknown): Problem {
  if (e instanceof CoreError) {
    const said = e.message.trim()
    if (e.status === 404 || e.status === 501) {
      return {
        message: 'This core build has no Witness routes yet.',
        hint: 'Snapshots and verify start working once the Go side ships them. No code was uploaded.',
        unavailable: true,
      }
    }
    return {
      message: said || `The core answered ${e.status}.`,
      hint: 'No code was uploaded. Try again; if it keeps failing, the core log on :7710 has the reason.',
      unavailable: false,
    }
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return {
    message: said || 'The core did not answer.',
    hint: 'Witness runs on the local core at :7710. Start it with make dev and try again. No code was uploaded.',
    unavailable: false,
  }
}

/** Zone-free, human date for a real ISO stamp; an unreadable one is shown as-is. */
function stamp(iso: string) {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

function shortDigest(digest: string) {
  return digest.length > 26 ? `${digest.slice(0, 16)}…${digest.slice(-8)}` : digest
}

/** Which half of the proof is missing, in the order the UI names them. */
function missingHalves(b: { tsa: boolean; rekor: boolean }): string[] {
  const missing: string[] = []
  if (!b.tsa) missing.push('FreeTSA')
  if (!b.rekor) missing.push('Rekor')
  return missing
}

function newestFirst(a: WitnessView, b: WitnessView) {
  const ta = Date.parse(a.created)
  const tb = Date.parse(b.created)
  if (!Number.isNaN(ta) && !Number.isNaN(tb) && ta !== tb) return tb - ta
  if (a.created !== b.created) return b.created.localeCompare(a.created)
  return b.id - a.id
}

export function Witness({ apps, status }: { apps: AppView[]; status: CoreStatus }) {
  const { selectedId: selected } = useAppSelection()
  const [bundles, setBundles] = useState<WitnessView[]>([])
  const [listLoading, setListLoading] = useState(false)
  const [listProblem, setListProblem] = useState<Problem | null>(null)
  const [snapshotting, setSnapshotting] = useState(false)
  const [snapshotProblem, setSnapshotProblem] = useState<Problem | null>(null)
  const [verifying, setVerifying] = useState<number | null>(null)
  const [results, setResults] = useState<Record<number, VerifyResult>>({})
  const [verifyErrors, setVerifyErrors] = useState<Record<number, Problem>>({})
  const [detailFor, setDetailFor] = useState<WitnessView | null>(null)
  /** The button that opened the bundle dialog, so focus returns there on close. */
  const bundleTrigger = useRef<HTMLButtonElement | null>(null)
  /** One sentence per action for screen readers; the visible panels say the rest. */
  const [announcement, setAnnouncement] = useState('')
  const [toasts, setToasts] = useState<Toast[]>([])
  const toastSeq = useRef(0)
  const pushToast = useCallback((text: string, tone: Toast['tone'] = 'ok') => {
    toastSeq.current += 1
    const id = toastSeq.current
    setToasts((list) => [...list.slice(-2), { id, text, tone }])
    setAnnouncement(text)
  }, [])
  const dismissToast = useCallback(
    (id: number) => setToasts((list) => list.filter((t) => t.id !== id)),
    [],
  )
  const selectedApp = apps.find((a) => a.id === selected) ?? null

  /** The app on screen, so an answer for a previous app is never shown as this one's. */
  const selectedRef = useRef<number | null>(selected)
  const listSeq = useRef(0)

  useEffect(() => {
    selectedRef.current = selected
  }, [selected])

  // A result and a timeline belong to one app; switching starts clean.
  useEffect(() => {
    setBundles([])
    setResults({})
    setVerifyErrors({})
    setSnapshotProblem(null)
    setListProblem(null)
    setDetailFor(null)
    setVerifying(null)
    setAnnouncement('')
  }, [selected])

  const loadList = useCallback(async (appId: number, quiet = false) => {
    const mine = ++listSeq.current
    if (!quiet) setListLoading(true)
    try {
      const list = await api.witnessBundles(appId)
      if (mine !== listSeq.current || appId !== selectedRef.current) return
      setBundles(Array.isArray(list) ? [...list].sort(newestFirst) : [])
      setListProblem(null)
    } catch (e) {
      if (mine !== listSeq.current || appId !== selectedRef.current) return
      const problem = readProblem(e)
      setListProblem(problem)
      if (problem.unavailable) setBundles([])
    } finally {
      if (mine === listSeq.current) setListLoading(false)
    }
  }, [])

  // Read the timeline when an app is picked or the core comes back. No timer:
  // the list changes only when the user acts, and the user can refresh.
  useEffect(() => {
    if (selected === null || status !== 'online') return
    void loadList(selected)
  }, [selected, status, loadList])

  async function takeSnapshot() {
    if (selected === null || snapshotting) return
    const appId = selected
    const name = apps.find((a) => a.id === appId)?.name ?? 'the app'
    setSnapshotting(true)
    setSnapshotProblem(null)
    setAnnouncement(`Taking a snapshot of ${name}. Hashing the files now.`)
    try {
      const view = await api.witnessSnapshot(appId)
      if (appId !== selectedRef.current) return
      // Show the new snapshot immediately, then read the list the core stored
      // once. That is the only refetch; there is no background polling.
      setBundles((prev) => [view, ...prev.filter((b) => b.id !== view.id)].sort(newestFirst))
      await loadList(appId, true)
      const missing = missingHalves(view)
      setAnnouncement(
        missing.length === 0
          ? `Snapshot taken. FreeTSA and Rekor both recorded. Digest ${shortDigest(view.digest)}.`
          : `Snapshot taken. ${missing.join(' and ')} pending. Digest ${shortDigest(view.digest)}.`,
      )
    } catch (e) {
      if (appId !== selectedRef.current) return
      const problem = readProblem(e)
      setSnapshotProblem(problem)
      setAnnouncement(`Snapshot failed: ${problem.message}`)
    } finally {
      setSnapshotting(false)
    }
  }

  async function verify(b: WitnessView) {
    if (selected === null || verifying !== null) return
    const appId = selected
    setVerifying(b.id)
    setVerifyErrors((prev) => {
      const next = { ...prev }
      delete next[b.id]
      return next
    })
    try {
      const res = await api.witnessVerify(appId, b.id)
      if (appId !== selectedRef.current) return
      setResults((prev) => ({ ...prev, [b.id]: res }))
      const complete = res.ok && res.digest && res.tsa && res.rekor
      if (complete) {
        setAnnouncement(
          `Verified. FreeTSA and Rekor both check out for the snapshot from ${stamp(b.created)}.`,
        )
      } else {
        const problems = res.problems ?? []
        const changed = res.changed ?? []
        setAnnouncement(
          `Verification failed. ${problems.join('. ') || 'The proof does not add up.'}${
            changed.length > 0 ? ` Changed files: ${changed.join(', ')}.` : ''
          }`,
        )
      }
    } catch (e) {
      if (appId !== selectedRef.current) return
      const problem = readProblem(e)
      setVerifyErrors((prev) => ({ ...prev, [b.id]: problem }))
      setAnnouncement(`Verification could not run. ${problem.message}`)
    } finally {
      setVerifying(null)
    }
  }

  const app = apps.find((a) => a.id === selected)
  const unavailable = listProblem?.unavailable ?? false
  const blockedReason =
    status !== 'online'
      ? 'The core is offline, so nothing can be hashed or timestamped.'
      : selected === null
        ? apps.length === 0
          ? 'Add an app first — a snapshot belongs to one.'
          : 'Pick an app above.'
        : unavailable
          ? 'This core build has no Witness routes yet.'
          : null
  const pendingHalves = bundles.some((b) => missingHalves(b).length > 0)

  return (
    <>
      <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
        <div className="max-w-xl">
          <p className="text-[13px] leading-[1.55] text-ash">
            A timestamped record of what your app was and when — enough to prove you had it first,
            without uploading your code.
          </p>
        </div>
        <div className="flex flex-col items-end gap-1.5">
          <Button
            type="button"
            variant="primary"
            onClick={() => void takeSnapshot()}
            disabled={status !== 'online' || selected === null || snapshotting || unavailable}
            aria-describedby={blockedReason ? 'witness-snapshot-why' : undefined}
          >
            {snapshotting ? 'Taking snapshot…' : 'Take snapshot'}
          </Button>
          {blockedReason && (
            <p id="witness-snapshot-why" className="max-w-[240px] text-right text-[11px] text-ash">
              {blockedReason}
            </p>
          )}
        </div>
      </div>

      <p role="status" className="sr-only">
        {announcement}
      </p>

      {status !== 'online' && (
        <div className="mb-5 rounded-md border border-seam bg-basalt px-4 py-3 text-sm text-ash">
          <span className="font-medium text-ivory">Vantage core is not running.</span> Snapshots are
          hashed and stored by the core on <code className="font-mono text-ivory">:7710</code>; start
          it with <code className="font-mono text-ivory">make dev</code> and this screen fills in.
        </div>
      )}

      {apps.length === 0 && (
        <Card className="py-10 text-center">
          <CardTitle className="text-base">Nothing to witness yet</CardTitle>
          <CardBody className="mx-auto mt-2 max-w-md">
            Add an app on the Apps screen first. A snapshot belongs to one app — a live URL or a
            source folder — and every snapshot you take is kept here in order.
          </CardBody>
        </Card>
      )}

      {snapshotProblem && (
        <div role="alert" className="mb-5 rounded-md border border-ember/40 bg-basalt px-4 py-3">
          <p className="text-sm text-ember">{snapshotProblem.message}</p>
          <p className="mt-1 text-xs text-ash">{snapshotProblem.hint}</p>
        </div>
      )}

      {listProblem && !listProblem.unavailable && (
        <div role="alert" className="mb-5 rounded-md border border-ember/40 bg-basalt px-4 py-3">
          <p className="text-sm text-ember">{listProblem.message}</p>
          <p className="mt-1 text-xs text-ash">{listProblem.hint}</p>
        </div>
      )}

      {listProblem?.unavailable && (
        <div className="mb-5 rounded-md border border-seam bg-basalt px-4 py-3 text-sm text-ash">
          <span className="font-medium text-ivory">{listProblem.message}</span> {listProblem.hint}
        </div>
      )}

      {selected !== null && listLoading && bundles.length === 0 && !listProblem && (
        <p role="status" className="text-sm text-ash">
          Reading snapshots…
        </p>
      )}

      {selected !== null && !listLoading && !listProblem && bundles.length === 0 && (
        <Card>
          <CardTitle>No snapshots yet</CardTitle>
          <CardBody className="mt-2 max-w-2xl space-y-2">
            <p>
              A snapshot reads the app as it is right now, hashes every file, and folds those hashes
              into one digest — a fingerprint for that exact version. FreeTSA, an outside timestamp
              authority, stamps the fingerprint with a time. Rekor, a public transparency log, writes
              it down. Anyone can then check that this version existed when you say it did.
            </p>
            <p>
              Nothing leaves this machine except the hashes and the fingerprint — never your code.
              Verifying later re-reads the app and names the files that changed since.
            </p>
          </CardBody>
        </Card>
      )}

      {bundles.length > 0 && (
        <section aria-labelledby="witness-timeline" className="mb-2">
          <div className="mb-2 flex items-baseline justify-between gap-3">
            <h2
              id="witness-timeline"
              className="text-[11px] uppercase tracking-widest text-ash"
            >
              Snapshots · {bundles.length}
            </h2>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => selected !== null && void loadList(selected)}
              disabled={status !== 'online' || selected === null || listLoading}
            >
              {listLoading ? 'Refreshing…' : 'Refresh'}
            </Button>
          </div>
          <p className="mb-3 text-[11px] leading-snug text-ash">
            FreeTSA is an outside timestamp authority; Rekor is a public transparency log. A snapshot
            is only verified when both halves check out.
          </p>

          <ol className="space-y-3">
            {bundles.map((b) => {
              const missing = missingHalves(b)
              const result = results[b.id]
              const error = verifyErrors[b.id]
              const failed = result
                ? !(result.ok && result.digest && result.tsa && result.rekor)
                : false
              // Recorded halves only earn "Verified" until a verify says otherwise.
              const verified = missing.length === 0 && !failed
              return (
                <li key={b.id}>
                  <Card>
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0">
                        <h3 className="font-mono text-[13px] font-normal text-ivory">
                          <time dateTime={b.created}>{stamp(b.created)}</time>
                        </h3>
                        <p className="mt-0.5 text-xs text-ash">
                          {b.subjectName || app?.name || 'Snapshot'}
                          <span aria-hidden> · </span>
                          {b.kind === 'url' ? 'live URL' : 'source folder'}
                          <span aria-hidden> · </span>
                          {b.fileCount} {b.fileCount === 1 ? 'file' : 'files'}
                        </p>
                        {/* The attested time is the only date a third party can
                            check; the date above is the bundle's own claim. */}
                        {b.tsaGenTime && (
                          <p className="mt-0.5 text-[11px] text-ash">
                            Attested by {authorityOf(b)} at{' '}
                            <time dateTime={b.tsaGenTime}>{stamp(b.tsaGenTime)}</time>
                          </p>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge tone={b.tsa ? 'verdigris' : 'ash'}>
                          {authorityOf(b)} {b.tsa ? 'recorded' : 'pending'}
                        </Badge>
                        <Badge tone={b.rekor ? 'verdigris' : 'ash'}>
                          Rekor {b.rekor ? 'logged' : 'pending'}
                        </Badge>
                      </div>
                    </div>

                    {(b.canariesMissing?.length ?? 0) > 0 && (
                      <p className="mt-3 rounded border border-ember/40 px-3 py-2 text-[11px] leading-snug text-ember">
                        {b.canariesMissing!.length} canary {b.canariesMissing!.length === 1 ? 'mark is' : 'marks are'} named
                        but were not found in the witnessed files: {b.canariesMissing!.join(', ')}. They are
                        declared, not planted, so they do not prove the code carried them.
                      </p>
                    )}
                    {(b.notes?.length ?? 0) > 0 && (
                      <details className="mt-3 rounded border border-seam px-3 py-2 text-[11px] text-ash">
                        <summary className="cursor-pointer text-ivory">
                          Partial snapshot · {b.notes!.length} {b.notes!.length === 1 ? 'thing' : 'things'} left out
                        </summary>
                        <ul className="mt-1 list-disc pl-4">
                          {b.notes!.map((n) => (
                            <li key={n}>{n}</li>
                          ))}
                        </ul>
                      </details>
                    )}

                    <div className="mt-3 flex flex-wrap items-center gap-2 rounded border border-seam bg-void/60 px-3 py-2">
                      <span className="text-[10px] uppercase tracking-widest text-ash">
                        Digest (fingerprint)
                      </span>
                      {b.digest ? (
                        <>
                          <code
                            className="min-w-0 flex-1 truncate font-mono text-[11px] text-ivory"
                            title={b.digest}
                          >
                            {shortDigest(b.digest)}
                          </code>
                          <CopyDigest digest={b.digest} what={`snapshot from ${stamp(b.created)}`} />
                        </>
                      ) : (
                        <span className="text-[11px] text-ash">No digest recorded in this entry.</span>
                      )}
                    </div>

                    <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
                      <p
                        className={cn(
                          'text-xs',
                          verified ? 'text-verdigris' : failed ? 'text-ember' : 'text-ash',
                        )}
                      >
                        {failed
                          ? 'Verification did not pass — see below'
                          : verified
                            ? `Verified · ${authorityOf(b)} + Rekor recorded`
                            : `${missing.join(' and ')} pending`}
                      </p>
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          onClick={() => void verify(b)}
                          disabled={status !== 'online' || verifying !== null}
                        >
                          {verifying === b.id ? 'Verifying…' : 'Verify'}
                          <span className="sr-only"> snapshot from {stamp(b.created)}</span>
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          onClick={(e) => {
                            bundleTrigger.current = e.currentTarget
                            setDetailFor(b)
                          }}
                          disabled={status !== 'online'}
                        >
                          Details
                          <span className="sr-only"> of the snapshot from {stamp(b.created)}</span>
                        </Button>
                      </div>
                    </div>

                    {error && (
                      <div role="alert" className="mt-3 rounded-md border border-ember/40 bg-void px-4 py-3">
                        <p className="text-xs text-ember">{error.message}</p>
                        <p className="mt-1 text-[11px] text-ash">{error.hint}</p>
                      </div>
                    )}

                    {result && <VerifyPanel result={result} when={b.created} digest={b.digest} />}
                  </Card>
                </li>
              )
            })}
          </ol>

          {pendingHalves && (
            <p className="mt-3 text-[11px] leading-snug text-ash">
              A half that was still pending when the snapshot was taken can land a moment later.
              Refresh to pick it up; a snapshot is only called verified when both FreeTSA and Rekor
              check out.
            </p>
          )}
        </section>
      )}

      {selected !== null && selectedApp && (
        <div className="mt-6">
          <EvidencePanel app={selectedApp} status={status} onToast={pushToast} />
        </div>
      )}

      <Toaster toasts={toasts} onDismiss={dismissToast} />

      {selected !== null && (
        <BundleDialog
          // Remount per snapshot so a previous bundle never flashes in the new one.
          key={detailFor?.id ?? 'none'}
          open={detailFor !== null}
          onOpenChange={(open) => {
            if (!open) {
              setDetailFor(null)
              // The remount above takes Radix's own focus restore with it, so put
              // the keyboard user back on the Bundle button they came from.
              window.requestAnimationFrame(() => bundleTrigger.current?.focus())
            }
          }}
          appId={selected}
          view={detailFor}
        />
      )}
    </>
  )
}

/**
 * What a verify actually proved. Both halves plus the digest are the only
 * combination that earns "Verified"; anything else says which half is missing
 * and, when the core names them, which files no longer match.
 */
function VerifyPanel({
  result,
  when,
  digest,
}: {
  result: VerifyResult
  when: string
  digest: string
}) {
  const complete = result.ok && result.digest && result.tsa && result.rekor
  if (complete) {
    return (
      <div role="status" className="mt-3 rounded-md border border-verdigris/40 bg-void px-4 py-3">
        <p className="text-sm text-verdigris">
          Verified · {stamp(when)} · FreeTSA + Rekor
        </p>
        {digest && <p className="mt-1.5 break-all font-mono text-[11px] text-ivory">{digest}</p>}
      </div>
    )
  }

  const problems = result.problems ?? []
  const changed = result.changed ?? []
  const halves = [
    `Digest ${result.digest ? 'matches' : 'does not match'}`,
    `FreeTSA ${result.tsa ? 'checks out' : 'missing'}`,
    `Rekor ${result.rekor ? 'checks out' : 'missing'}`,
  ]

  return (
    <div role="alert" className="mt-3 rounded-md border border-ember/40 bg-void px-4 py-3">
      <p className="text-sm font-medium text-ember">
        {result.digest ? 'Snapshot matches, but the proof is incomplete' : 'Verification failed'}
      </p>
      <p className="mt-1 text-xs text-ash">{halves.join(' · ')}</p>

      {problems.length > 0 && (
        <ul className="mt-2 list-disc space-y-0.5 pl-5 text-xs text-ivory/90">
          {problems.map((p, i) => (
            <li key={`${i}-${p}`}>{p}</li>
          ))}
        </ul>
      )}

      {changed.length > 0 && (
        <div className="mt-3">
          <p className="text-xs text-ash">
            {changed.length === 1
              ? 'File that changed since the snapshot'
              : `Files that changed since the snapshot (${changed.length})`}
          </p>
          <ul className="mt-1 space-y-0.5">
            {changed.map((f) => (
              <li key={f} className="break-all font-mono text-[11px] text-ivory">
                {f}
              </li>
            ))}
          </ul>
        </div>
      )}

      {problems.length === 0 && changed.length === 0 && (
        <p className="mt-2 text-xs text-ash">
          The core did not return a reason for this result. Nothing was uploaded by the check.
        </p>
      )}
    </div>
  )
}

function CopyDigest({ digest, what }: { digest: string; what: string }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  const timer = useRef<number | undefined>(undefined)

  useEffect(
    () => () => {
      if (timer.current) window.clearTimeout(timer.current)
    },
    [],
  )

  async function copy() {
    const ok = await copyText(digest)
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
        Copy
        <span className="sr-only"> digest for the {what}</span>
      </Button>
      <span
        role="status"
        aria-live="polite"
        className={cn('text-[11px]', state === 'failed' ? 'text-ember' : 'text-verdigris')}
      >
        {state === 'copied'
          ? 'Copied'
          : state === 'failed'
            ? 'Copy failed — select the digest text instead.'
            : ''}
      </span>
    </span>
  )
}

/** The stored artifact, for someone who wants to see what the proof carries. */
function BundleDialog({
  open,
  onOpenChange,
  appId,
  view,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  appId: number
  view: WitnessView | null
}) {
  const [bundle, setBundle] = useState<WitnessBundle | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)
  const [loading, setLoading] = useState(false)
  const seq = useRef(0)

  const bundleId = view?.id ?? null

  useEffect(() => {
    if (!open || bundleId === null) return
    const mine = ++seq.current
    setLoading(true)
    setBundle(null)
    setProblem(null)
    api
      .witnessBundle(appId, bundleId)
      .then((b) => {
        if (mine === seq.current) setBundle(b)
      })
      .catch((e) => {
        if (mine === seq.current) setProblem(readProblem(e))
      })
      .finally(() => {
        if (mine === seq.current) setLoading(false)
      })
    return () => {
      seq.current++
    }
  }, [open, appId, bundleId])

  const files = bundle?.subject?.files ?? []
  const canaries = bundle?.canaries ?? []

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent aria-describedby="bundle-desc" className="w-[min(640px,calc(100vw-2rem))]">
        <DialogTitle>Snapshot details</DialogTitle>
        <DialogDescription id="bundle-desc">
          What the core stored for this snapshot — the artifact you would hand to someone who doubts
          the date. FreeTSA is an outside timestamp authority; Rekor is a public transparency log.
        </DialogDescription>

        {loading && (
          <p role="status" className="mt-4 text-sm text-ash">
            Reading the bundle…
          </p>
        )}

        {problem && (
          <div role="alert" className="mt-4 rounded-md border border-ember/40 bg-void px-4 py-3">
            <p className="text-sm text-ember">{problem.message}</p>
            <p className="mt-1 text-xs text-ash">{problem.hint}</p>
          </div>
        )}

        {bundle && (
          <div
            className="scroll-thin mt-4 max-h-[60vh] space-y-4 overflow-y-auto pr-1 text-sm"
            tabIndex={0}
            role="group"
            aria-label="Bundle contents"
          >
            <dl className="space-y-1.5 text-xs">
              <div className="flex justify-between gap-4">
                <dt className="text-ash">Taken</dt>
                <dd className="text-ivory">{stamp(bundle.created)}</dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-ash">Subject</dt>
                <dd className="text-ivory">
                  {bundle.subject?.name || 'unnamed'} ·{' '}
                  {bundle.subject?.kind === 'url' ? 'live URL' : 'source folder'}
                </dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-ash">Files hashed</dt>
                <dd className="text-ivory">{files.length}</dd>
              </div>
            </dl>

            <div>
              <div className="text-[10px] uppercase tracking-widest text-ash">
                Digest (fingerprint)
              </div>
              <p className="mt-1 break-all rounded border border-seam bg-void px-3 py-2 font-mono text-[11px] text-ivory">
                {bundle.digest || 'No digest recorded in this bundle.'}
              </p>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="rounded border border-seam px-3 py-2">
                <div className="text-[10px] uppercase tracking-widest text-ash">FreeTSA</div>
                {bundle.tsa ? (
                  <>
                    <p className="mt-1 truncate font-mono text-[11px] text-ivory" title={bundle.tsa.url}>
                      {bundle.tsa.url || 'URL not recorded'}
                    </p>
                    <p className="mt-1 text-[11px] text-verdigris">Timestamp token present</p>
                  </>
                ) : (
                  <p className="mt-1 text-[11px] text-ash">No timestamp in this bundle yet.</p>
                )}
              </div>
              <div className="rounded border border-seam px-3 py-2">
                <div className="text-[10px] uppercase tracking-widest text-ash">
                  Rekor (public log)
                </div>
                {bundle.rekor ? (
                  <>
                    <p className="mt-1 truncate font-mono text-[11px] text-ivory" title={bundle.rekor.uuid}>
                      {bundle.rekor.uuid || 'UUID not recorded'}
                    </p>
                    <p className="mt-1 text-[11px] text-verdigris">
                      Logged at index {bundle.rekor.logIndex}
                    </p>
                  </>
                ) : (
                  <p className="mt-1 text-[11px] text-ash">No transparency-log entry yet.</p>
                )}
              </div>
            </div>

            <div>
              <div className="text-[10px] uppercase tracking-widest text-ash">
                Canaries · {canaries.length}
              </div>
              {canaries.length > 0 ? (
                <ul className="mt-1 flex flex-wrap gap-1.5">
                  {canaries.map((c) => (
                    <li
                      key={c}
                      className="rounded border border-seam px-2 py-0.5 font-mono text-[11px] text-ivory"
                    >
                      {c}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-1 text-[11px] text-ash">No canaries in this bundle.</p>
              )}
            </div>

            {files.length > 0 && (
              <div>
                <div className="text-[10px] uppercase tracking-widest text-ash">
                  File hashes
                </div>
                <ul className="mt-1 space-y-0.5">
                  {files.slice(0, FILES_SHOWN).map((f) => (
                    <li key={f.path} className="flex justify-between gap-3 text-[11px]">
                      <span className="truncate font-mono text-ivory" title={f.path}>
                        {f.path}
                      </span>
                      <span className="shrink-0 font-mono text-ash">
                        {f.sha256 ? shortDigest(f.sha256) : 'no hash'}
                      </span>
                    </li>
                  ))}
                </ul>
                {files.length > FILES_SHOWN && (
                  <p className="mt-1 text-[11px] text-ash">
                    Showing {FILES_SHOWN} of {files.length} files. The digest covers all of them.
                  </p>
                )}
              </div>
            )}
          </div>
        )}

        <div className="mt-5 flex justify-end">
          <DialogClose asChild>
            <Button type="button" variant="ghost">
              Close
            </Button>
          </DialogClose>
        </div>
      </DialogContent>
    </Dialog>
  )
}

/** The authority's host, so the badge never says "FreeTSA" for a DigiCert token. */
function authorityOf(b: WitnessView): string {
  const url = b.tsaUrl ?? ''
  if (!url) return 'timestamp authority'
  try {
    const host = new URL(url).host
    return host === 'freetsa.org' ? 'FreeTSA' : host
  } catch {
    return url
  }
}
