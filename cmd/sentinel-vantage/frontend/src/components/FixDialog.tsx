import { useCallback, useEffect, useId, useRef, useState } from 'react'
import { api, type ApplyResult, type Finding, type FixPreview } from '../lib/api'
import { Button } from './ui/button'
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogTitle } from './ui/dialog'
import { cn } from '../lib/utils'

/**
 * The core reports errors as {"error": "..."} and lib/api turns them into a
 * CoreError. A core that predates these routes is a normal case this week, so a
 * 404 or 501 gets a plain sentence plus the server's own wording, never a blank
 * body and never a crash.
 */
function readError(e: unknown): { message: string; hint: string } {
  const err = e as { status?: number; message?: string } | null
  const message = err?.message?.trim() || 'The core did not answer.'
  if (err?.status === 404)
    return { message, hint: 'This core build has no patch for this finding yet. Nothing was changed.' }
  if (err?.status === 501)
    return { message, hint: 'This core build cannot patch this finding yet. Nothing was changed.' }
  return { message, hint: 'Nothing on disk was changed.' }
}

type DiffTone = 'add' | 'remove' | 'hunk' | 'meta' | 'context'

const diffTone: Record<DiffTone, string> = {
  add: 'bg-verdigris/10 text-verdigris',
  remove: 'bg-ember/10 text-ember',
  hunk: 'text-ash',
  meta: 'text-ash/80',
  context: 'text-ivory/85',
}

function toneOf(line: string): DiffTone {
  // Content decides, not the first character: --- and +++ are file headers, not
  // a removal and an addition.
  if (line.startsWith('---') || line.startsWith('+++')) return 'meta'
  if (line.startsWith('@@')) return 'hunk'
  if (/^(diff |index |new file|deleted file|old mode|new mode|similarity |rename |Binary files)/.test(line))
    return 'meta'
  if (line.startsWith('+')) return 'add'
  if (line.startsWith('-')) return 'remove'
  return 'context'
}

function Diff({ diff, files }: { diff: string; files: string[] }) {
  const labelId = useId()
  const lines = diff.replace(/\r\n/g, '\n').split('\n')
  if (lines.length > 1 && lines[lines.length - 1] === '') lines.pop()

  const added = lines.filter((l) => toneOf(l) === 'add').length
  const removed = lines.filter((l) => toneOf(l) === 'remove').length
  const empty = lines.join('').trim() === ''

  return (
    <figure className="mt-4">
      <figcaption
        id={labelId}
        className="flex flex-wrap items-baseline justify-between gap-2 text-xs text-ash"
      >
        <span>
          {files.length === 1
            ? `Proposed patch for ${files[0]}`
            : `Proposed patch across ${files.length} files`}
        </span>
        {!empty && (
          <span className="font-mono text-[11px]">
            <span className="text-verdigris">+{added}</span>{' '}
            <span className="text-ember">−{removed}</span>
          </span>
        )}
      </figcaption>
      <div
        role="group"
        aria-labelledby={labelId}
        tabIndex={0}
        className="scroll-thin mt-2 max-h-72 overflow-auto rounded-md border border-seam bg-void p-3 font-mono text-[11px] leading-relaxed"
      >
        {empty ? (
          <p className="text-ash">The core returned an empty patch.</p>
        ) : (
          <pre className="m-0">
            {lines.map((line, i) => (
              <span key={i} className={cn('block whitespace-pre px-1', diffTone[toneOf(line)])}>
                {line.length === 0 ? '\u00a0' : line}
              </span>
            ))}
          </pre>
        )}
      </div>
    </figure>
  )
}

function ErrorNote({ error }: { error: { message: string; hint: string } }) {
  return (
    <div role="alert" className="mt-4 rounded-md border border-ember/40 bg-void px-4 py-3">
      <p className="text-sm text-ember">{error.message}</p>
      <p className="mt-1 text-xs text-ash">{error.hint}</p>
    </div>
  )
}

export function FixDialog({
  open,
  onOpenChange,
  appId,
  finding,
  canBranch,
  onApplied,
  onScanAgain,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  appId: number
  finding: Finding | null
  /** Folder apps may keep the patch on a branch; a URL app has no files. */
  canBranch?: boolean
  onApplied?: (result: ApplyResult, finding: Finding) => void
  onScanAgain: () => void
}) {
  const [preview, setPreview] = useState<FixPreview | null>(null)
  const [loading, setLoading] = useState(false)
  const [previewError, setPreviewError] = useState<unknown>(null)
  const [applying, setApplying] = useState(false)
  const [applyError, setApplyError] = useState<unknown>(null)
  const [result, setResult] = useState<ApplyResult | null>(null)
  const seq = useRef(0)

  const findingId = finding?.id ?? null

  const loadPreview = useCallback(async () => {
    if (findingId === null) return
    const mine = ++seq.current
    setLoading(true)
    setPreview(null)
    setPreviewError(null)
    setApplyError(null)
    setResult(null)
    try {
      const next = await api.fixPreview(appId, findingId)
      if (seq.current === mine) setPreview(next)
    } catch (e) {
      if (seq.current === mine) setPreviewError(e)
    } finally {
      if (seq.current === mine) setLoading(false)
    }
  }, [appId, findingId])

  useEffect(() => {
    if (!open) {
      // A close invalidates whatever is still in flight.
      seq.current++
      return
    }
    void loadPreview()
  }, [open, loadPreview])

  async function apply(branch = false) {
    if (findingId === null || applying) return
    setApplying(true)
    setApplyError(null)
    try {
      const res = await api.fixApply(appId, findingId, branch ? { branch: true } : undefined)
      if (!res.applied) {
        setApplyError(new Error('The core answered but reported that nothing was applied.'))
        return
      }
      setResult(res)
      if (finding) onApplied?.(res, finding)
    } catch (e) {
      setApplyError(e)
    } finally {
      setApplying(false)
    }
  }

  // Esc and the overlay would otherwise close a dialog whose patch is mid-write.
  function changeOpen(next: boolean) {
    if (!next && applying) return
    onOpenChange(next)
  }

  const files = preview ? (preview.files?.length ? preview.files : [preview.path]) : []
  const previewProblem = previewError ? readError(previewError) : null
  const applyProblem = applyError ? readError(applyError) : null

  const title = result
    ? 'Fix applied'
    : preview
      ? preview.title || 'Review the fix'
      : previewProblem
        ? 'Fix unavailable'
        : 'Preparing fix'

  const description = result
    ? result.branch
      ? 'The fix is committed on the branch below. Your own branch is untouched and the working tree is clean.'
      : 'The patch is on disk. Re-scanning is what proves it worked.'
    : applying
      ? 'Writing the patch to disk. Nothing else is touched.'
      : previewProblem
        ? 'Dragnet could not prepare this patch. Nothing on disk was changed.'
        : preview
          ? 'Review the patch before it is written. Nothing changes until you apply it.'
          : 'Reading the finding and building a patch. Nothing is written until you apply it.'

  return (
    <Dialog open={open} onOpenChange={changeOpen}>
      <DialogContent
        aria-describedby="fix-dialog-desc"
        className="w-[min(720px,calc(100vw-2rem))]"
      >
        <DialogTitle>{title}</DialogTitle>
        <DialogDescription id="fix-dialog-desc">{description}</DialogDescription>

        {loading && (
          <p role="status" className="mt-4 text-sm text-ash">
            Preparing…
          </p>
        )}

        {previewProblem && <ErrorNote error={previewProblem} />}

        {applying && (
          <p role="status" className="sr-only">
            Applying the patch…
          </p>
        )}

        {preview && !loading && (
          <>
            <div className="mt-4 flex flex-wrap items-center gap-x-2 gap-y-1">
              <span className="text-[10px] uppercase tracking-widest text-ash">Touches</span>
              {files.map((f) => (
                <span
                  key={f}
                  className="rounded border border-seam px-2 py-0.5 font-mono text-[11px] text-ivory"
                >
                  {f}
                </span>
              ))}
            </div>
            {!result && <Diff diff={preview.diff} files={files} />}
          </>
        )}

        {result && (
          <div role="status" className="mt-4 rounded-md border border-verdigris/40 bg-void px-4 py-3">
            <p className="text-sm text-verdigris">
              Patch written to{' '}
              <span className="font-mono text-ivory">{result.path || preview?.path || 'the file'}</span>.
            </p>
            {result.branch && (
              <>
                <p className="mt-1 text-sm text-ash">
                  Committed on branch{' '}
                  <span className="font-mono text-ivory">{result.branch}</span>. You are back on{' '}
                  <span className="font-mono text-ivory">{result.from ?? 'your branch'}</span>.
                </p>
                <p className="mt-1 flex flex-wrap items-center gap-2 text-sm text-ash">
                  <span>Review it with</span>
                  <code className="rounded border border-seam bg-void px-2 py-0.5 font-mono text-[11px] text-ivory">
                    git diff {result.from ?? '<branch>'}..{result.branch}
                  </code>
                  <span>then merge or delete it.</span>
                </p>
              </>
            )}
            <p className="mt-1 text-sm text-ash">
              Scan again to verify: Dragnet re-reads the app, and the copyability score should move
              if the leak is gone.
            </p>
          </div>
        )}

        {applyProblem && <ErrorNote error={applyProblem} />}

        <div className="mt-5 flex flex-wrap justify-end gap-2">
          {result ? (
            <>
              <DialogClose asChild>
                <Button type="button" variant="ghost">
                  Close
                </Button>
              </DialogClose>
              <Button type="button" variant="primary" onClick={onScanAgain}>
                Scan again
              </Button>
            </>
          ) : previewProblem ? (
            <>
              <DialogClose asChild>
                <Button type="button" variant="ghost">
                  Close
                </Button>
              </DialogClose>
              <Button type="button" variant="secondary" onClick={() => void loadPreview()}>
                Try again
              </Button>
            </>
          ) : (
            <>
              <DialogClose asChild>
                <Button type="button" variant="ghost" disabled={applying}>
                  Cancel
                </Button>
              </DialogClose>
              {canBranch && (
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => void apply(true)}
                  disabled={loading || applying || !preview}
                  title="Commit the fix on a branch of its own and leave your branch and working tree untouched"
                >
                  Apply on new branch
                </Button>
              )}
              <Button
                type="button"
                variant="primary"
                onClick={() => void apply()}
                disabled={loading || applying || !preview}
              >
                {loading ? 'Preparing…' : applying ? 'Applying…' : 'Apply fix'}
              </Button>
            </>
          )}
        </div>
      </DialogContent>
    </Dialog>
  )
}
