import { useCallback, useEffect, useRef, useState } from 'react'
import { api, type ApplyAllResult, type FixPlan } from '../../lib/api'
import { Button } from '../ui/button'
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogTitle } from '../ui/dialog'

/** Fixes listed before the rest collapse into "and N more". */
const SHOWN = 8

/** The core's own words when it gave some; a bare 404 means this core predates the route. */
function problemOf(e: unknown): string {
  const err = e as { status?: number; message?: string } | null
  const message = err?.message?.trim()
  if (err?.status === 404 && (!message || /^(404 )?(page )?not found$/i.test(message)))
    return 'This core build cannot plan automatic fixes yet. Restart Sentinel to enable this.'
  return message || 'The core did not answer.'
}

/** The core's reason for editing in place, in a sentence a user can act on. */
function inPlaceSentence(reason: string | undefined): string {
  switch (reason) {
    case 'this folder is not a git repository':
      return 'This folder is not under git, so the files are edited in place. Commit or back up first.'
    case 'HEAD is detached':
      return 'HEAD is detached, so no branch can be made and the files are edited in place. Commit or back up first.'
    case 'the repository has no commits yet':
      return 'The repository has no commits yet, so no branch can be made and the files are edited in place. Commit or back up first.'
    case undefined:
      return 'The files are edited in place. Commit or back up first.'
    default:
      return `The files are edited in place (${reason}). Commit or back up first.`
  }
}

/**
 * Lists the automatic fixes Dragnet would make and applies them on Apply.
 * Opening the dialog only reads the plan; nothing is written until Apply.
 * Focus is restored by the screen that opens it, as for FixDialog.
 */
export function AutoFixDialog({
  open,
  onOpenChange,
  appId,
  onApplied,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  appId: number
  /** Called with the core's result once the fixes are applied. The dialog has already closed. */
  onApplied: (result: ApplyAllResult) => void
}) {
  const [plan, setPlan] = useState<FixPlan | null>(null)
  const [loading, setLoading] = useState(false)
  const [planError, setPlanError] = useState<unknown>(null)
  const [applying, setApplying] = useState(false)
  const [applyError, setApplyError] = useState<unknown>(null)
  const seq = useRef(0)

  const loadPlan = useCallback(async () => {
    const mine = ++seq.current
    setLoading(true)
    setPlan(null)
    setPlanError(null)
    setApplyError(null)
    try {
      const next = await api.dragnetFixPlan(appId)
      if (seq.current === mine) setPlan(next)
    } catch (e) {
      if (seq.current === mine) setPlanError(e)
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
    void loadPlan()
  }, [open, loadPlan])

  const inBranch = plan?.mode === 'branch'
  const blockedIds = new Set(inBranch ? plan?.blocked.map((b) => b.findingId) : [])
  // In branch mode a blocked fix is skipped, so it is not something Apply will write.
  const toApply = plan ? plan.fixes.filter((f) => !blockedIds.has(f.findingId)) : []
  const shown = toApply.slice(0, SHOWN)
  const hidden = toApply.length - shown.length
  const blocked = inBranch ? (plan?.blocked ?? []) : []
  const n = toApply.length

  async function apply() {
    if (applying || !plan || n === 0) return
    setApplying(true)
    setApplyError(null)
    let res: ApplyAllResult
    try {
      res = await api.dragnetApplyAll(appId, { branch: true })
    } catch (e) {
      setApplyError(e)
      return
    } finally {
      setApplying(false)
    }
    onOpenChange(false)
    onApplied(res)
  }

  // Esc and the overlay would otherwise close a dialog whose fixes are mid-write.
  function changeOpen(next: boolean) {
    if (!next && applying) return
    onOpenChange(next)
  }

  const title = planError
    ? 'Fixes unavailable'
    : plan
      ? n === 0
        ? 'Nothing to fix automatically'
        : `Fix ${n} ${n === 1 ? 'thing' : 'things'} automatically`
      : 'Preparing fixes'

  return (
    <Dialog open={open} onOpenChange={changeOpen}>
      <DialogContent aria-describedby="autofix-dialog-desc" className="w-[min(600px,calc(100vw-2rem))]">
        <DialogTitle>{title}</DialogTitle>
        <DialogDescription id="autofix-dialog-desc">
          No AI is involved. Sentinel makes these exact edits itself: each one is a small, fixed patch you can review.
        </DialogDescription>

        {loading && (
          <p role="status" className="mt-4 text-sm text-ash">
            Reading the fixes…
          </p>
        )}

        {planError != null && <ErrorNote error={planError} />}

        {applying && (
          <p role="status" className="sr-only">
            Applying the fixes…
          </p>
        )}

        {plan && !loading && (
          <>
            {n === 0 ? (
              <p className="mt-4 text-sm text-ash">Nothing can be fixed automatically right now.</p>
            ) : (
              <>
                <ul
                  aria-label="Fixes to apply"
                  className="mt-4 max-h-[320px] divide-y divide-seam overflow-y-auto rounded-md border border-seam"
                >
                  {shown.map((f) => (
                    <li key={f.findingId} className="px-4 py-2.5">
                      <p className="text-sm text-ivory">{f.title}</p>
                      <p className="mt-0.5 break-all font-mono text-[11px] text-ash">
                        {f.path || f.files.join(', ')}
                      </p>
                    </li>
                  ))}
                  {hidden > 0 && <li className="px-4 py-2.5 text-[12px] text-ash">and {hidden} more</li>}
                </ul>
              </>
            )}

            {n > 0 &&
              (plan.mode === 'branch' ? (
                <div className="mt-4 rounded-md border border-seam bg-void px-4 py-3">
                  <p className="text-sm text-ash">
                    Saved on a new branch (<span className="font-mono text-ivory">sentinel/fix-all-…</span>).{' '}
                    {plan.git.branch ? (
                      <>
                        Your current branch <span className="font-mono text-ivory">{plan.git.branch}</span> is not
                        touched.
                      </>
                    ) : (
                      'Your current branch is not touched.'
                    )}{' '}
                    To undo, delete that branch.
                  </p>
                </div>
              ) : (
                <div className="mt-4 rounded-md border border-gold/60 bg-void px-4 py-3">
                  <p className="text-sm text-ivory">{inPlaceSentence(plan.modeReason)}</p>
                </div>
              ))}

            {blocked.length > 0 && (
              <div className="mt-4 rounded-md border border-ember/40 bg-void px-4 py-3">
                <p className="text-sm text-ember">
                  {blocked.length} {blocked.length === 1 ? 'fix is' : 'fixes are'} skipped because their files have
                  uncommitted changes: commit or stash them first
                </p>
                <ul className="mt-2 space-y-0.5">
                  {blocked.map((b) => (
                    <li key={b.findingId} className="break-all font-mono text-[11px] text-ash">
                      {b.path}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </>
        )}

        {applyError != null && <ErrorNote error={applyError} />}

        <div className="mt-5 flex flex-wrap justify-end gap-2">
          {planError ? (
            <>
              <DialogClose asChild>
                <Button type="button" variant="ghost">
                  Close
                </Button>
              </DialogClose>
              <Button type="button" variant="secondary" onClick={() => void loadPlan()}>
                Try again
              </Button>
            </>
          ) : plan && n === 0 ? (
            <DialogClose asChild>
              <Button type="button" variant="ghost">
                Close
              </Button>
            </DialogClose>
          ) : (
            <>
              <DialogClose asChild>
                <Button type="button" variant="ghost" disabled={applying}>
                  Cancel
                </Button>
              </DialogClose>
              {n > 0 && (
                <Button type="button" variant="primary" onClick={() => void apply()} disabled={loading || applying}>
                  {applying ? 'Applying…' : `Apply ${n} ${n === 1 ? 'fix' : 'fixes'}`}
                </Button>
              )}
            </>
          )}
        </div>
      </DialogContent>
    </Dialog>
  )
}

/** A failure shown inline in ember, with the core's own words. */
function ErrorNote({ error }: { error: unknown }) {
  return (
    <div role="alert" className="mt-4 rounded-md border border-ember/40 bg-void px-4 py-3">
      <p className="text-sm text-ember">{problemOf(error)}</p>
    </div>
  )
}
