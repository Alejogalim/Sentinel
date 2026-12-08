import { useCallback, useEffect, useRef, useState } from 'react'
import { api, CoreError, type TripwireApply, type TripwirePatch } from '../../lib/api'
import { Diff } from '../Diff'
import { Button } from '../ui/button'
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogTitle } from '../ui/dialog'

/** The core's own words when it has them; a plain sentence otherwise. */
function problemOf(e: unknown): string {
  if (e instanceof CoreError) {
    const said = e.message.trim()
    if (e.status === 404 || e.status === 501)
      return 'This core build cannot build a patch yet. Restart Sentinel to enable it.'
    if (/already planted/i.test(said)) return 'These marks are already in the source.'
    if (/changed since this preview/i.test(said))
      return 'The patch changed since you previewed it. Preview again and review the new diff.'
    if (/no local source/i.test(said)) return 'This app has no local source to patch.'
    return said || `The core answered ${e.status}.`
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return said || 'The core did not answer.'
}

/**
 * The patch Sentinel writes on its own: built from the tree as it is now, shown
 * in full, then committed on a branch of its own. Opening reads only; nothing is
 * written until Apply, and the apply sends the preview's hash back so the core
 * refuses a patch that moved underneath it.
 *
 * `onApplied` runs after the dialog has closed. Focus is restored by the screen.
 */
export function ApplyMarksDialog({
  open,
  onOpenChange,
  appId,
  kindsNote,
  onApplied,
  returnFocus,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  appId: number
  /** Which kinds this patch covers, in the screen's words. */
  kindsNote: string
  onApplied: (result: TripwireApply) => void
  /** The control that opened this dialog, so focus goes back to it on close. */
  returnFocus: HTMLElement | null
}) {
  const [preview, setPreview] = useState<TripwirePatch | null>(null)
  const [loading, setLoading] = useState(false)
  const [loadProblem, setLoadProblem] = useState<string | null>(null)
  const [applying, setApplying] = useState(false)
  const [applyProblem, setApplyProblem] = useState<string | null>(null)
  const seq = useRef(0)

  const load = useCallback(async () => {
    const mine = ++seq.current
    setLoading(true)
    setPreview(null)
    setLoadProblem(null)
    setApplyProblem(null)
    try {
      const next = await api.tripwirePreview(appId)
      if (seq.current !== mine) return
      if (!next || typeof next.diff !== 'string') {
        setLoadProblem('The core returned no patch.')
        return
      }
      setPreview({
        diff: next.diff,
        files: Array.isArray(next.files) ? next.files : [],
        hash: typeof next.hash === 'string' ? next.hash : undefined,
      })
    } catch (e) {
      if (seq.current === mine) setLoadProblem(problemOf(e))
    } finally {
      if (seq.current === mine) setLoading(false)
    }
  }, [appId])

  useEffect(() => {
    if (!open) {
      // A close invalidates whatever is still in flight.
      seq.current++
      return
    }
    void load()
  }, [open, load])

  /** Always on a branch of its own: the working tree is left exactly as it was. */
  async function apply() {
    if (applying || !preview) return
    if (!preview.hash) {
      setApplyProblem('This preview has no fingerprint. Build it again, then apply.')
      return
    }
    setApplying(true)
    setApplyProblem(null)
    let res: TripwireApply
    try {
      res = await api.tripwireApply(appId, { branch: true, diffHash: preview.hash })
    } catch (e) {
      setApplyProblem(problemOf(e))
      setApplying(false)
      return
    }
    setApplying(false)
    if (!res.applied) {
      setApplyProblem('The core answered but reported that nothing was applied.')
      return
    }
    onOpenChange(false)
    onApplied(res)
  }

  // Esc and the overlay must not close a dialog whose patch is mid-write.
  function changeOpen(next: boolean) {
    if (!next && applying) return
    onOpenChange(next)
  }

  const files = preview ? (preview.files.length ? preview.files : ['the app']) : []

  return (
    <Dialog open={open} onOpenChange={changeOpen}>
      <DialogContent
        aria-describedby="tripwire-apply-desc"
        className="w-[min(760px,calc(100vw-2rem))]"
        // Radix would drop focus on body: the screen's own button takes it back.
        onCloseAutoFocus={(event) => {
          event.preventDefault()
          returnFocus?.focus?.()
        }}
      >
        <DialogTitle>Apply marks automatically</DialogTitle>
        <DialogDescription id="tripwire-apply-desc">
          {loading ? 'Building the patch from your files…' : `${kindsNote} The rest needs your agent.`}
        </DialogDescription>

        {loadProblem !== null && (
          <div role="alert" className="mt-4 rounded-md border border-ember/40 bg-void px-4 py-3">
            <p className="text-sm text-ember">{loadProblem}</p>
            <p className="mt-1 text-xs text-ash">Nothing on disk was changed.</p>
          </div>
        )}

        {applying && (
          <p role="status" className="sr-only">
            Writing the patch…
          </p>
        )}

        {preview && !loading && (
          <>
            <Diff diff={preview.diff} files={files} />
            <div className="mt-4 rounded-md border border-seam bg-void px-4 py-3">
              <p className="text-sm text-ash">
                Committed on a new branch (
                <span className="font-mono text-ivory">sentinel/tripwire-…</span>). Your current
                branch is not touched. To undo, delete that branch.
              </p>
            </div>
          </>
        )}

        {applyProblem !== null && (
          <div role="alert" className="mt-4 rounded-md border border-ember/40 bg-void px-4 py-3">
            <p className="text-sm text-ember">{applyProblem}</p>
            <p className="mt-1 text-xs text-ash">Nothing on disk was changed.</p>
          </div>
        )}

        <div className="mt-5 flex flex-wrap justify-end gap-2">
          {loadProblem !== null ? (
            <>
              <DialogClose asChild>
                <Button type="button" variant="ghost">
                  Close
                </Button>
              </DialogClose>
              <Button type="button" variant="secondary" onClick={() => void load()}>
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
              <Button
                type="button"
                variant="primary"
                onClick={() => void apply()}
                disabled={loading || applying || !preview}
              >
                {applying ? 'Applying…' : 'Apply on a branch'}
              </Button>
            </>
          )}
        </div>
      </DialogContent>
    </Dialog>
  )
}
