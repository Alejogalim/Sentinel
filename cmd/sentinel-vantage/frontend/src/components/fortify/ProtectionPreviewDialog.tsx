import { useCallback, useEffect, useRef, useState } from 'react'
import {
  api,
  CoreError,
  type FortifyPreview,
  type FortifyApplyResult,
  type MazeDecoy,
  type ProtectionItem,
} from '../../lib/api'
import { Diff } from '../Diff'
import { Button } from '../ui/button'
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogTitle } from '../ui/dialog'

/**
 * The core's own words when it has some; a plain sentence for the 409s it
 * answers with a code instead of a message.
 */
function problemOf(e: unknown): string {
  if (e instanceof CoreError) {
    const code = (e.body as { code?: string } | null)?.code
    switch (code) {
      case 'applied':
        return 'This one is already in place, so the patch would be empty.'
      case 'not_applicable':
        return 'This protection does not apply to this app.'
      case 'agent_only':
        return 'Sentinel has no generator for this stack. Hand it to your agent instead.'
    }
    if (e.status === 404 || e.status === 501)
      return 'This core build cannot plan protections yet. Restart Sentinel to enable this.'
    const said = e.message.trim()
    return said || `The core answered ${e.status}.`
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return said || 'The core did not answer.'
}

/** The decoys the trap content serves, once it is published. */
function DecoyList({ prefix, decoys }: { prefix: string; decoys: MazeDecoy[] }) {
  return (
    <div className="mt-4">
      <p className="text-[12px] text-ash">
        Decoys served under <span className="font-mono text-ivory">{prefix}/</span>:
      </p>
      <ul aria-label="Trap decoys" className="mt-2 divide-y divide-seam/60 rounded-md border border-seam">
        {decoys.map((d) => (
          <li key={d.route} className="px-3 py-2">
            <p className="break-all font-mono text-[11px] text-ivory">{d.route}</p>
            <p className="text-[11px] text-ash">
              {d.kind} · {d.body.length} characters · marks a copy with its canary
            </p>
          </li>
        ))}
      </ul>
    </div>
  )
}

/**
 * One protection's patch, built from the tree as it is now. Opening reads only;
 * nothing is written until Apply. Focus is restored by the panel that opens it.
 */
export function ProtectionPreviewDialog({
  open,
  onOpenChange,
  appId,
  item,
  branch,
  trapPrefix,
  trapPublished,
  onApplied,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  appId: number
  /** The item whose patch is shown; null while the dialog is closed. */
  item: ProtectionItem | null
  /** The panel's branch choice: the patch is committed on a branch when true. */
  branch: boolean
  trapPrefix: string
  /** Trap content is on disk: its decoys can be listed. */
  trapPublished: boolean
  /** Called with the core's result once the patch is written. The dialog has closed. */
  onApplied: (result: FortifyApplyResult) => void
}) {
  const [preview, setPreview] = useState<FortifyPreview | null>(null)
  const [loading, setLoading] = useState(false)
  const [loadProblem, setLoadProblem] = useState<string | null>(null)
  const [applying, setApplying] = useState(false)
  const [applyProblem, setApplyProblem] = useState<string | null>(null)
  const seq = useRef(0)
  const id = item?.id ?? ''

  const load = useCallback(async () => {
    if (id === '') return
    const mine = ++seq.current
    setLoading(true)
    setPreview(null)
    setLoadProblem(null)
    setApplyProblem(null)
    try {
      const next = await api.fortifyPreview(appId, id)
      if (seq.current === mine) setPreview(next)
    } catch (e) {
      if (seq.current === mine) setLoadProblem(problemOf(e))
    } finally {
      if (seq.current === mine) setLoading(false)
    }
  }, [appId, id])

  useEffect(() => {
    if (!open) {
      // A close invalidates whatever is still in flight.
      seq.current++
      return
    }
    void load()
  }, [open, load])

  async function apply() {
    if (applying || !preview || !item) return
    setApplying(true)
    setApplyProblem(null)
    let res: FortifyApplyResult
    try {
      res = await api.fortifyApply(appId, [item.id], { branch, hash: preview.hash })
    } catch (e) {
      setApplyProblem(problemOf(e))
      return
    } finally {
      setApplying(false)
    }
    onOpenChange(false)
    onApplied(res)
  }

  // Esc and the overlay would otherwise close a dialog whose patch is mid-write.
  function changeOpen(next: boolean) {
    if (!next && applying) return
    onOpenChange(next)
  }

  const decoys = trapPublished ? (preview?.decoys ?? []).filter((d) => d && typeof d.route === 'string') : []

  return (
    <Dialog open={open} onOpenChange={changeOpen}>
      <DialogContent aria-describedby="protect-preview-desc" className="w-[min(720px,calc(100vw-2rem))]">
        <DialogTitle>{item?.title ?? 'Protection'}</DialogTitle>
        <DialogDescription id="protect-preview-desc">
          {loading ? 'Building the patch from your files…' : (item?.why ?? '')}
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
            <Diff diff={preview.diff} files={preview.files} />
            {decoys.length > 0 && <DecoyList prefix={trapPrefix} decoys={decoys} />}
            <div className="mt-4 rounded-md border border-seam bg-void px-4 py-3">
              <p className="text-sm text-ash">
                {branch ? (
                  <>
                    Saved on a new branch (<span className="font-mono text-ivory">sentinel/fortify-…</span>). Your
                    current branch is not touched. To undo, delete that branch.
                  </>
                ) : (
                  'The files are edited in place. Commit or back up first.'
                )}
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
              <Button type="button" variant="primary" onClick={() => void apply()} disabled={loading || applying || !preview}>
                {applying ? 'Applying…' : branch ? 'Apply on a branch' : 'Apply'}
              </Button>
            </>
          )}
        </div>
      </DialogContent>
    </Dialog>
  )
}
