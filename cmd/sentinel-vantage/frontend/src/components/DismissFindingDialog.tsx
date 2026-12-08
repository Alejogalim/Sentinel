import { useEffect, useState, type FormEvent } from 'react'
import { api, type DismissResult, type Finding } from '../lib/api'
import { categoryLabel, shortLocation } from '../lib/findings'
import { Button } from './ui/button'
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from './ui/dialog'

const REASON_MAX = 300

const labelClass = 'mb-1.5 block text-[12px] font-medium text-ash'

/** A bare "not found" means the route itself is missing: an older core still
    running. The dismiss route's own 404 names the finding or the app. */
function problemOf(e: unknown): string {
  const err = e as { status?: number; message?: string } | null
  const message = err?.message?.trim()
  if (err?.status === 404 && (!message || /^(404 )?(page )?not found$/i.test(message))) {
    return 'This core build has no dismiss route yet. Restart Sentinel (make stop, then make dev).'
  }
  if (message) return message
  return 'The core did not answer.'
}

export function DismissFindingDialog({
  open,
  onOpenChange,
  appId,
  finding,
  onDismissed,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  appId: number
  finding: Finding | null
  onDismissed: (result: DismissResult) => void
}) {
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)

  // The parent keys this dialog per finding, so a fresh open starts clean.
  useEffect(() => {
    if (open) {
      setReason('')
      setError(null)
    }
  }, [open])

  function changeOpen(next: boolean) {
    if (!next && busy) return
    onOpenChange(next)
  }

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (!finding || busy) return
    setBusy(true)
    setError(null)
    try {
      const result = await api.dragnetDismiss(appId, finding.id, reason.trim() || undefined)
      onOpenChange(false)
      onDismissed(result)
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={changeOpen}>
      <DialogContent aria-describedby="dismiss-finding-desc">
        <DialogTitle>
          {finding ? categoryLabel[finding.category] : 'Not an issue'}
        </DialogTitle>
        <DialogDescription id="dismiss-finding-desc" className="mt-2 text-[13px] leading-relaxed text-ash">
          Mark this as not an issue? Sentinel will stop reporting it for this app and recompute the
          score. You can restore it later.
        </DialogDescription>

        {finding && (
          <p className="mt-4 flex flex-wrap items-center gap-x-2 text-[12px] text-ash">
            <span className="uppercase tracking-widest">{finding.severity}</span>
            <span aria-hidden>·</span>
            <span className="break-all font-mono text-[11px] text-ivory/90">{shortLocation(finding)}</span>
          </p>
        )}

        <form onSubmit={submit} className="mt-5">
          <label htmlFor="dismiss-reason" className={labelClass}>
            Reason (optional)
          </label>
          <textarea
            id="dismiss-reason"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            maxLength={REASON_MAX}
            disabled={busy}
            rows={3}
            aria-describedby="dismiss-reason-hint"
            placeholder="Why it is fine here, e.g. a dev-only script"
            className="min-h-[72px] w-full resize-y rounded-md border border-ash/40 bg-void px-3 py-2 text-[13px] text-ivory placeholder:text-ash disabled:opacity-60"
          />
          <div className="mt-1.5 flex items-center justify-between gap-3 text-[11px] text-ash">
            <span id="dismiss-reason-hint">Kept with the dismissal, so the next reader knows why.</span>
            <span aria-hidden className="shrink-0 tabular-nums">
              {reason.length}/{REASON_MAX}
            </span>
          </div>

          {error !== null && (
            <p role="alert" className="mt-4 text-[13px] text-ember">
              {problemOf(error)}
            </p>
          )}

          <div className="mt-6 flex flex-wrap items-center justify-end gap-3">
            <DialogClose asChild>
              <Button type="button" variant="ghost" size="sm" disabled={busy}>
                Cancel
              </Button>
            </DialogClose>
            <Button type="submit" variant="primary" size="sm" loading={busy} disabled={!finding}>
              Not an issue
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}
