import { useCallback, useEffect, useRef, useState } from 'react'
import {
  api,
  CoreError,
  type Canary,
  type Decoded,
  type TripwireApply,
  type TripwireHit,
  type TripwirePatch,
  type TripwireSession,
} from '../lib/api'
import type { AppView } from '../lib/useApps'
import type { CoreStatus } from '../lib/useCore'
import { Diff } from '../components/Diff'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '../components/ui/card'
import { cn } from '../lib/utils'

type Problem = { message: string; hint: string; unavailable: boolean }

/**
 * The core answers {"error": "..."}, which lib/api turns into a CoreError.
 * A core built before the Tripwire routes is a normal state while the Go side
 * lands, so 404 and 501 become a plain sentence instead of an error page.
 */
function readProblem(e: unknown): Problem {
  if (e instanceof CoreError) {
    const said = e.message.trim()
    if (e.status === 404 && /app not found/i.test(said)) {
      return {
        message: 'That app no longer exists.',
        hint: 'Remove it from the list or add it again. Nothing was written to your app.',
        unavailable: false,
      }
    }
    if (e.status === 404 || e.status === 501) {
      return {
        message: 'This core build has no Tripwire routes yet.',
        hint: 'Canaries, patching and decoding start working once the Go side ships them. Nothing was written to your app.',
        unavailable: true,
      }
    }
    if (e.status === 409) {
      // The core's body distinguishes the three 409s a patch route can answer.
      if (/already planted/i.test(said)) {
        return {
          message: 'These canaries are already in the source.',
          hint: 'Nothing was written. Review the existing patch, or regenerate the set and preview a new one.',
          unavailable: false,
        }
      }
      if (/changed since this preview/i.test(said)) {
        return {
          message: 'The patch changed since you previewed it.',
          hint: 'Preview again and review the new diff. Nothing was written to your app.',
          unavailable: false,
        }
      }
      if (/no local source/i.test(said)) {
        return {
          message: 'This app has no local source to patch.',
          hint: 'A link has no files. Decode what it hands out below instead. Nothing was written.',
          unavailable: false,
        }
      }
      return {
        message: said || 'The core refused this patch.',
        hint: 'Nothing was written to your app. Preview again, then apply the new diff.',
        unavailable: false,
      }
    }
    return {
      message: said || `The core answered ${e.status}.`,
      hint: 'Nothing was written to your app. Try again; if it keeps failing, the core log on :7710 has the reason.',
      unavailable: false,
    }
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return {
    message: said || 'The core did not answer.',
    hint: 'Tripwire runs on the local core at :7710. Start it with make dev and try again. Nothing was written to your app.',
    unavailable: false,
  }
}

/** A malformed row must not crash the table; only what the core named is shown. */
function canariesOf(input: unknown): Canary[] {
  if (!Array.isArray(input)) return []
  return input.filter(
    (c): c is Canary =>
      Boolean(c) && typeof c === 'object' && typeof (c as Canary).value === 'string',
  )
}

/** Lists the core did not send read as empty, never as an invented hit. */
function normaliseDecoded(input: Decoded): Decoded {
  const raw = (input && typeof input === 'object' ? input : {}) as Partial<Decoded>
  const sessionsOf = (v: unknown): TripwireSession[] =>
    Array.isArray(v)
      ? v
          .filter((s): s is TripwireSession => Boolean(s) && typeof s === 'object')
          .map((s) => ({
            session: typeof s.session === 'string' ? s.session : '',
            evidence: Array.isArray(s.evidence)
              ? s.evidence.filter((e): e is string => typeof e === 'string')
              : [],
          }))
      : []
  return {
    hits: Array.isArray(raw.hits)
      ? raw.hits.filter((h): h is TripwireHit => Boolean(h) && typeof h === 'object')
      : [],
    sessions: sessionsOf(raw.sessions),
    candidates: sessionsOf(raw.candidates),
    skipped: Array.isArray(raw.skipped)
      ? raw.skipped.filter((s): s is string => typeof s === 'string')
      : [],
  }
}

/** Zone-free, human date for a real ISO stamp; an unreadable one is shown as-is. */
function stamp(iso: string) {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

const kindLabel: Record<string, string> = {
  function: 'function',
  field: 'field',
  endpoint: 'endpoint',
  sku: 'SKU',
}

function ErrorNote({ error }: { error: Problem }) {
  return (
    <div role="alert" className="mt-3 rounded-md border border-ember/40 bg-void px-4 py-3">
      <p className="text-sm text-ember">{error.message}</p>
      <p className="mt-1 text-xs text-ash">{error.hint}</p>
    </div>
  )
}

/** One decoded session list; matched and candidate lists differ only in wording. */
function SessionList({
  title,
  empty,
  sessions,
}: {
  title: string
  empty: string
  sessions: TripwireSession[]
}) {
  return (
    <div>
      <h3 className="mb-2 text-[11px] uppercase tracking-widest text-ash">{title}</h3>
      {sessions.length === 0 ? (
        <p className="text-sm text-ash">{empty}</p>
      ) : (
        <ul className="space-y-2">
          {sessions.map((s) => (
            <li key={s.session} className="rounded-md border border-seam bg-void px-3 py-2">
              <code className="font-mono text-[12px] text-gold">{s.session}</code>
              {s.evidence && s.evidence.length > 0 && (
                <ul className="mt-1 space-y-0.5">
                  {s.evidence.map((e, i) => (
                    <li key={`${s.session}-${i}`} className="text-[11px] text-ash">
                      {e}
                    </li>
                  ))}
                </ul>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

export function Tripwire({ apps, status }: { apps: AppView[]; status: CoreStatus }) {
  const [selected, setSelected] = useState<number | null>(apps[0]?.id ?? null)
  const [canaries, setCanaries] = useState<Canary[]>([])
  const [loadingCanaries, setLoadingCanaries] = useState(false)
  const [canariesProblem, setCanariesProblem] = useState<Problem | null>(null)
  const [generating, setGenerating] = useState(false)
  const [generateProblem, setGenerateProblem] = useState<Problem | null>(null)
  const [askingToRegenerate, setAskingToRegenerate] = useState(false)

  const [preview, setPreview] = useState<TripwirePatch | null>(null)
  const [previewProblem, setPreviewProblem] = useState<Problem | null>(null)
  const [previewing, setPreviewing] = useState(false)
  const [applying, setApplying] = useState<'file' | 'branch' | null>(null)
  const [applyProblem, setApplyProblem] = useState<Problem | null>(null)
  const [result, setResult] = useState<TripwireApply | null>(null)

  const [text, setText] = useState('')
  const [decoding, setDecoding] = useState(false)
  const [decoded, setDecoded] = useState<Decoded | null>(null)
  const [decodeProblem, setDecodeProblem] = useState<Problem | null>(null)

  /** One sentence per action for screen readers; the visible panels say the rest. */
  const [announcement, setAnnouncement] = useState('')

  /** The app on screen, so an answer for a previous app is never shown as this one's. */
  const selectedRef = useRef<number | null>(selected)
  const canarySeq = useRef(0)

  useEffect(() => {
    if (selected === null && apps.length > 0) setSelected(apps[0].id)
  }, [apps, selected])

  useEffect(() => {
    selectedRef.current = selected
  }, [selected])

  // Canaries, a patch and its preview belong to one app; switching starts clean.
  useEffect(() => {
    setCanaries([])
    setCanariesProblem(null)
    setGenerateProblem(null)
    setPreview(null)
    setPreviewProblem(null)
    setResult(null)
    setApplyProblem(null)
    setAnnouncement('')
    setAskingToRegenerate(false)
  }, [selected])

  const loadCanaries = useCallback(async (appId: number) => {
    const mine = ++canarySeq.current
    setLoadingCanaries(true)
    try {
      const list = await api.tripwireCanaries(appId)
      if (mine !== canarySeq.current || appId !== selectedRef.current) return
      setCanaries(canariesOf(list))
      setCanariesProblem(null)
    } catch (e) {
      if (mine !== canarySeq.current || appId !== selectedRef.current) return
      setCanaries([])
      setCanariesProblem(readProblem(e))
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
    setAskingToRegenerate(false)
    setGenerating(true)
    setGenerateProblem(null)
    try {
      const list = await api.tripwireGenerate(appId, regenerate ? { regenerate: true } : undefined)
      if (appId !== selectedRef.current) return
      const next = canariesOf(list)
      setCanaries(next)
      // A new canary set makes a patch built from the old one stale.
      setPreview(null)
      setPreviewProblem(null)
      setResult(null)
      setApplyProblem(null)
      setCanariesProblem(null)
      setAnnouncement(
        `${next.length} ${next.length === 1 ? 'canary' : 'canaries'} ${
          regenerate ? 'regenerated' : 'ready'
        }.`,
      )
    } catch (e) {
      if (appId === selectedRef.current) setGenerateProblem(readProblem(e))
    } finally {
      setGenerating(false)
    }
  }

  async function loadPreview() {
    if (selected === null || previewing || applying) return
    const appId = selected
    setPreviewing(true)
    setPreviewProblem(null)
    setApplyProblem(null)
    setResult(null)
    try {
      const next = await api.tripwirePreview(appId)
      if (appId !== selectedRef.current) return
      if (!next || typeof next.diff !== 'string') {
        setPreviewProblem({
          message: 'The core returned no patch.',
          hint: 'Nothing was written to your app.',
          unavailable: false,
        })
        return
      }
      setPreview({
        diff: next.diff,
        files: Array.isArray(next.files) ? next.files : [],
        hash: typeof next.hash === 'string' ? next.hash : undefined,
      })
      setAnnouncement('Patch preview ready. Nothing has been written yet.')
    } catch (e) {
      if (appId === selectedRef.current) setPreviewProblem(readProblem(e))
    } finally {
      setPreviewing(false)
    }
  }

  async function apply(branch: boolean) {
    if (selected === null || applying || !preview) return
    const appId = selected
    if (!preview.hash) {
      setApplyProblem({
        message: 'This preview has no fingerprint.',
        hint: 'Rebuild the preview, review the new diff, then apply. Nothing was written to your app.',
        unavailable: false,
      })
      return
    }
    setApplying(branch ? 'branch' : 'file')
    setApplyProblem(null)
    try {
      const res = await api.tripwireApply(appId, { branch, diffHash: preview.hash })
      if (appId !== selectedRef.current) return
      if (!res.applied) {
        setApplyProblem({
          message: 'The core answered but reported that nothing was applied.',
          hint: 'Nothing was changed on disk. Try the preview again.',
          unavailable: false,
        })
        return
      }
      setResult(res)
      // The patch is written, but the reviewer's real question is whether the
      // app still builds. Say it before they ship it.
      if (res.build?.ran && !res.build.ok) {
        setApplyProblem({
          message: `The patch was written, but the ${res.build.tool ?? 'build'} check failed.`,
          hint: (res.build.output ?? '').split('\n').slice(-3).join(' ') || 'Undo the patch or fix the error before shipping.',
          unavailable: false,
        })
      } else if (res.build && !res.build.ran) {
        setApplyProblem({
          message: 'The patch was written, but it was not compiled.',
          hint: res.build.skipped ?? 'No toolchain was available to check the build.',
          unavailable: false,
        })
      }
      setAnnouncement(
        res.branch
          ? `Patch committed on branch ${res.branch}.`
          : `Canaries planted in ${res.path || 'your app'}.`,
      )
    } catch (e) {
      if (appId === selectedRef.current) setApplyProblem(readProblem(e))
    } finally {
      setApplying(null)
    }
  }

  async function decode() {
    if (decoding || text.trim() === '') return
    setDecoding(true)
    setDecodeProblem(null)
    try {
      const next = normaliseDecoded(await api.tripwireDecode(text))
      setDecoded(next)
      setAnnouncement(
        `${next.hits.length} ${next.hits.length === 1 ? 'canary' : 'canaries'} found, ${
          next.sessions.length
        } ${next.sessions.length === 1 ? 'session' : 'sessions'} matched.`,
      )
    } catch (e) {
      setDecoded(null)
      setDecodeProblem(readProblem(e))
    } finally {
      setDecoding(false)
    }
  }

  const app = apps.find((a) => a.id === selected)
  const files = preview ? (preview.files.length ? preview.files : ['the app']) : []
  const hasCanaries = canaries.length > 0

  return (
    <>
      <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold">Tripwire</h1>
          <p className="mt-1 text-sm text-ash">
            Decoys and watermarks in your own naming style, so a clone can be traced back to the
            session that took it.
          </p>
        </div>
        <Button
          variant="primary"
          onClick={() => {
            if (hasCanaries) setAskingToRegenerate(true)
            else void generate(false)
          }}
          disabled={status !== 'online' || selected === null || generating}
          title={
            hasCanaries
              ? 'Generate a new active set; the old marks stay decodable but leave Witness and Maze'
              : 'Generate canaries for this app'
          }
        >
          {generating ? 'Generating…' : hasCanaries ? 'Regenerate' : 'Generate canaries'}
        </Button>
      </div>

      {askingToRegenerate && (
        <div
          role="alertdialog"
          aria-label="Replace canaries"
          className="mb-5 rounded-md border border-gold/40 bg-void px-4 py-3"
        >
          <p className="text-sm text-ivory">
            Replace this app’s {canaries.length} active {canaries.length === 1 ? 'canary' : 'canaries'}?
          </p>
          <p className="mt-1 text-xs text-ash">
            New marks are generated for Witness and Maze. Old marks stay decodable for copies already
            out there, but any source patch built from the old set must be rebuilt.
          </p>
          <div className="mt-3 flex flex-wrap justify-end gap-2">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => setAskingToRegenerate(false)}
              disabled={generating}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="primary"
              size="sm"
              onClick={() => void generate(true)}
              disabled={generating}
            >
              {generating ? 'Regenerating…' : 'Regenerate'}
            </Button>
          </div>
        </div>
      )}

      <p role="status" className="sr-only">
        {announcement}
      </p>

      {apps.length === 0 && (
        <Card className="py-10 text-center">
          <CardTitle className="text-base">Nothing to mark yet</CardTitle>
          <CardBody className="mx-auto mt-2 max-w-md">
            Add an app on the Apps screen first — a source folder for the canaries patch, or a link
            to decode what a copy hands back.
          </CardBody>
        </Card>
      )}

      {apps.length > 0 && (
        <div className="mb-5 flex flex-wrap gap-2" role="group" aria-label="App to mark">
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

      {apps.length > 0 && (
        <div className="space-y-5">
          <Card>
            <CardHeader>
              <div>
                <CardTitle>Canaries</CardTitle>
                <p className="mt-1 text-xs text-ash">
                  Fake names shaped like your app’s own. They live in the local store — never in
                  this repository.
                </p>
              </div>
              <Badge tone={hasCanaries ? 'gold' : 'ash'}>
                {hasCanaries ? `${canaries.length} planted` : 'none yet'}
              </Badge>
            </CardHeader>

            {loadingCanaries && (
              <p role="status" className="text-sm text-ash">
                Reading canaries…
              </p>
            )}

            {!loadingCanaries && canariesProblem && <ErrorNote error={canariesProblem} />}

            {!loadingCanaries && !canariesProblem && !hasCanaries && (
              <CardBody>
                No canaries for {app?.name ?? 'this app'} yet. Generate a set, then preview the
                patch that plants them.
              </CardBody>
            )}

            {hasCanaries && (
              <div className="scroll-thin -mx-1 overflow-x-auto px-1">
                <table className="w-full border-collapse text-left text-sm">
                  <caption className="sr-only">Generated canaries for {app?.name}</caption>
                  <thead>
                    <tr className="text-[10px] uppercase tracking-widest text-ash">
                      <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">
                        Value
                      </th>
                      <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">
                        Kind
                      </th>
                      <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">
                        Where
                      </th>
                      <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">
                        Created
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {canaries.map((c) => (
                      <tr key={c.value} className="align-top">
                        <th scope="row" className="border-b border-seam/60 px-2 py-2 text-left">
                          <code className="font-mono text-[12px] text-gold">{c.value}</code>
                        </th>
                        <td className="border-b border-seam/60 px-2 py-2 text-xs text-ash">
                          {kindLabel[c.kind] ?? c.kind}
                        </td>
                        <td className="border-b border-seam/60 px-2 py-2 font-mono text-[11px] text-ivory/90">
                          {c.where || '—'}
                        </td>
                        <td className="border-b border-seam/60 px-2 py-2 text-[11px] text-ash">
                          {c.created ? stamp(c.created) : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {generateProblem && <ErrorNote error={generateProblem} />}
          </Card>

          <Card>
            <CardHeader>
              <div>
                <CardTitle>Inject into source</CardTitle>
                <p className="mt-1 text-xs text-ash">
                  A reviewable patch, never a silent write. Preview it, then apply it to the
                  folder{app && app.hasFolder ? ` ${app.name}` : ''}.
                </p>
              </div>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void loadPreview()}
                disabled={
                  status !== 'online' ||
                  selected === null ||
                  !hasCanaries ||
                  !Boolean(app?.hasFolder) ||
                  previewing ||
                  applying !== null
                }
                title={
                  !hasCanaries
                    ? 'Generate canaries first'
                    : !app?.hasFolder
                      ? 'A link has no files to patch'
                      : 'Build the patch without writing it'
                }
              >
                {previewing ? 'Building…' : preview ? 'Rebuild preview' : 'Preview patch'}
              </Button>
            </CardHeader>

            {!hasCanaries && (
              <CardBody>Generate canaries first; there is nothing to patch yet.</CardBody>
            )}

            {!app?.hasFolder && hasCanaries && (
              <CardBody>
                A link has no files to patch. Decode what it hands out below, or point Tripwire at
                the app’s source folder.
              </CardBody>
            )}

            {previewProblem && <ErrorNote error={previewProblem} />}

            {preview && (
              <>
                <div className="mt-3 flex flex-wrap items-center gap-x-2 gap-y-1">
                  <span className="text-[10px] uppercase tracking-widest text-ash">Touches</span>
                  {preview.files.length === 0 && (
                    <span className="text-xs text-ash">no files named</span>
                  )}
                  {preview.files.map((f) => (
                    <span
                      key={f}
                      className="rounded border border-seam px-2 py-0.5 font-mono text-[11px] text-ivory"
                    >
                      {f}
                    </span>
                  ))}
                </div>

                <Diff diff={preview.diff} files={files} />

                {result ? (
                  <div
                    role="status"
                    className="mt-4 rounded-md border border-verdigris/40 bg-void px-4 py-3"
                  >
                    <p className="text-sm text-verdigris">
                      {result.branch ? (
                        <>
                          Patch committed on branch{' '}
                          <span className="font-mono text-ivory">{result.branch}</span>. You are
                          back on{' '}
                          <span className="font-mono text-ivory">{result.from ?? 'your branch'}</span>.
                        </>
                      ) : (
                        <>
                          Patch written to{' '}
                          <span className="font-mono text-ivory">
                            {result.path || 'your app'}
                          </span>
                          .
                        </>
                      )}
                    </p>
                    {result.branch && (
                      <p className="mt-1 flex flex-wrap items-center gap-2 text-sm text-ash">
                        <span>Review it with</span>
                        <code className="rounded border border-seam bg-void px-2 py-0.5 font-mono text-[11px] text-ivory">
                          git diff {result.from ?? '<branch>'}..{result.branch}
                        </code>
                        <span>then merge or delete it.</span>
                      </p>
                    )}
                  </div>
                ) : (
                  <p className="mt-3 text-xs text-ash">
                    Nothing has been written. Applying checks that the folder still produces this
                    exact diff and refuses if it changed since the preview.
                  </p>
                )}

                {applyProblem && <ErrorNote error={applyProblem} />}
              </>
            )}

            {preview && !result && (
              <div className="mt-4 flex flex-wrap justify-end gap-2">
                {app && app.hasFolder && (
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={() => void apply(true)}
                    disabled={applying !== null}
                    title="Commit the patch on a branch of its own and leave your branch and working tree untouched"
                  >
                    {applying === 'branch' ? 'Applying…' : 'Apply on new branch'}
                  </Button>
                )}
                <Button
                  type="button"
                  variant="primary"
                  onClick={() => void apply(false)}
                  disabled={applying !== null}
                >
                  {applying === 'file' ? 'Applying…' : 'Apply patch'}
                </Button>
              </div>
            )}
          </Card>

          <Card>
            <CardHeader>
              <div>
                <CardTitle>Decode</CardTitle>
                <p className="mt-1 text-xs text-ash">
                  Paste text, JSON or a HAR. Every stored canary is searched, and the ledger turns a
                  mark or key order back into the session that copied it.
                </p>
              </div>
              <Badge tone="ash">text · JSON · HAR</Badge>
            </CardHeader>

            <label htmlFor="tripwire-decode" className="text-[10px] uppercase tracking-widest text-ash">
              Captured response
            </label>
            <textarea
              id="tripwire-decode"
              value={text}
              onChange={(e) => setText(e.target.value)}
              spellCheck={false}
              rows={6}
              placeholder='Paste a page body, a JSON response, or a HAR file…'
              className="scroll-thin mt-2 w-full resize-y rounded-md border border-seam bg-void px-3 py-2 font-mono text-[11px] leading-relaxed text-ivory placeholder:text-ash/60"
            />

            <div className="mt-3 flex flex-wrap items-center gap-3">
              <Button
                type="button"
                variant="primary"
                size="sm"
                onClick={() => void decode()}
                disabled={decoding || text.trim() === ''}
              >
                {decoding ? 'Decoding…' : 'Decode'}
              </Button>
              {(text !== '' || decoded || decodeProblem) && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setText('')
                    setDecoded(null)
                    setDecodeProblem(null)
                  }}
                >
                  Clear
                </Button>
              )}
            </div>

            {decodeProblem && <ErrorNote error={decodeProblem} />}

            {decoded && (
              <div className="mt-4 space-y-4">
                <div>
                  <h3 className="mb-2 text-[11px] uppercase tracking-widest text-ash">
                    Canary hits · {decoded.hits.length}
                  </h3>
                  {decoded.hits.length === 0 ? (
                    <p className="text-sm text-ash">No stored canary appears here.</p>
                  ) : (
                    <div className="scroll-thin -mx-1 overflow-x-auto px-1">
                      <table className="w-full border-collapse text-left text-sm">
                        <thead>
                          <tr className="text-[10px] uppercase tracking-widest text-ash">
                            <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">
                              Canary
                            </th>
                            <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">
                              Kind
                            </th>
                            <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">
                              Mark
                            </th>
                            <th scope="col" className="border-b border-seam px-2 py-2 font-semibold">
                              Where
                            </th>
                          </tr>
                        </thead>
                        <tbody>
                          {decoded.hits.map((h, i) => (
                            <tr key={`${h.canary}-${h.where}-${i}`} className="align-top">
                              <th scope="row" className="border-b border-seam/60 px-2 py-2 text-left">
                                <code className="font-mono text-[12px] text-gold">{h.canary}</code>
                              </th>
                              <td className="border-b border-seam/60 px-2 py-2 text-xs text-ash">
                                {kindLabel[h.kind] ?? h.kind}
                              </td>
                              <td className="border-b border-seam/60 px-2 py-2 font-mono text-[11px] text-ivory">
                                {h.mark || '—'}
                              </td>
                              <td className="border-b border-seam/60 px-2 py-2 font-mono text-[11px] text-ivory/90">
                                {h.where || 'input'}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                <SessionList
                  title={`Matched sessions · ${decoded.sessions.length}`}
                  empty="No session in the ledger matches. A human session leaves no canary and no mark behind."
                  sessions={decoded.sessions}
                />

                {(decoded.candidates?.length ?? 0) > 0 && (
                  <SessionList
                    title={`Candidate sessions · ${decoded.candidates?.length ?? 0}`}
                    empty=""
                    sessions={decoded.candidates ?? []}
                  />
                )}

                {(decoded.skipped?.length ?? 0) > 0 && (
                  <div className="rounded-md border border-seam bg-void px-3 py-2">
                    <p className="text-sm text-ivory">Some files were too large to decode.</p>
                    <ul className="mt-1 space-y-0.5">
                      {decoded.skipped?.map((s) => (
                        <li key={s} className="font-mono text-[11px] text-ash">
                          {s}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </Card>
        </div>
      )}
    </>
  )
}
