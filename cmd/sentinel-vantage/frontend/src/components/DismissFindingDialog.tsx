import { useEffect, useState, type FormEvent } from 'react'
import { api, type DismissKind, type DismissResult, type Finding } from '../lib/api'
import { categoryLabel, shortLocation } from '../lib/findings'
import { cn } from '../lib/utils'
import { Button } from './ui/button'
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from './ui/dialog'

const REASON_MAX = 300
/** An accepted risk needs a reason of at least this many characters. */
const REASON_MIN_ACCEPTED = 10

const labelClass = 'mb-1.5 block text-[12px] font-medium text-ash'

const KINDS: { value: DismissKind; label: string; hint: string; action: string }[] = [
  {
    value: 'false_positive',
    label: 'Not a real problem',
    hint: 'Sentinel was wrong. It leaves the report for this app.',
    action: 'Not an issue',
  },
  {
    value: 'structural',
    label: 'The app needs this',
    hint: 'The app has to ship it. It moves to the structural list and is not scored.',
    action: 'Move to structural',
  },
  {
    value: 'accepted_risk',
    label: 'I accept the risk',
    hint: 'It is a real leak you choose to keep. It stays counted in Exposure and expires in 30 days.',
    action: 'Accept the risk',
  },
]

/** The success line for a dismissal, by kind. */
export function dismissNote(kind: DismissKind): string {
  if (kind === 'structural') return 'Moved to the structural list.'
  if (kind === 'accepted_risk') return 'Accepted for 30 days. Still counted in Exposure.'
  return 'Marked as not an issue.'
}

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
  onClosed,
onOpenChange,
  appId,
  finding,
  onDismissed,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** Runs after the exit animation, so the caller can drop the finding and move focus. */
  onClosed?: () => void
  appId: number
  finding: Finding | null
  onDismissed: (result: DismissResult, kind: DismissKind) => void
}) {
  const [kind, setKind] = useState<DismissKind>('false_positive')
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)

  // The parent keys this dialog per finding, so a fresh open starts clean.
  useEffect(() => {
    if (open) {
      setKind('false_positive')
      setReason('')
      setError(null)
    }
  }, [open])

  const trimmed = reason.trim()
  const accepted = kind === 'accepted_risk'
  const reasonOk = !accepted || trimmed.length >= REASON_MIN_ACCEPTED
  const option = KINDS.find((k) => k.value === kind) ?? KINDS[0]

  function changeOpen(next: boolean) {
    if (!next && busy) return
    onOpenChange(next)
  }

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (!finding || busy || !reasonOk) return
    setBusy(true)
    setError(null)
    try {
      const result = await api.dragnetDismiss(appId, finding.id, trimmed || undefined, kind)
      onOpenChange(false)
      onDismissed(result, kind)
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={changeOpen} onExitComplete={onClosed}>
      <DialogContent aria-describedby="dismiss-finding-desc">
        <DialogTitle>
          {finding ? categoryLabel[finding.category] : 'Not an issue'}
        </DialogTitle>
        <DialogDescription id="dismiss-finding-desc" className="mt-2 text-[13px] leading-relaxed text-ash">
          Pick what is true. You can restore any dismissal later from the Dismissed list.
        </DialogDescription>

        {finding && (
          <p className="mt-4 flex flex-wrap items-center gap-x-2 text-[12px] text-ash">
            <span className="uppercase tracking-widest">{finding.severity}</span>
            <span aria-hidden>·</span>
            <span className="break-all font-mono text-[11px] text-ivory/90">{shortLocation(finding)}</span>
          </p>
        )}

        <form onSubmit={submit} className="mt-5">
          <fieldset disabled={busy} className="m-0 min-w-0 border-0 p-0">
            <legend className={labelClass}>Why?</legend>
            <div className="flex flex-col gap-2">
              {KINDS.map((k) => (
                <label
                  key={k.value}
                  className={cn(
                    'flex cursor-pointer gap-3 rounded-md border bg-void px-3 py-2.5 transition-colors',
                    kind === k.value ? 'border-gold/60' : 'border-seam hover:border-ash/40',
                  )}
                >
                  <input
                    type="radio"
                    name="dismiss-kind"
                    value={k.value}
                    checked={kind === k.value}
                    onChange={() => setKind(k.value)}
                    className="mt-0.5 size-4 shrink-0 accent-gold"
                  />
                  <span className="min-w-0">
                    <span className="block text-[13px] text-ivory">{k.label}</span>
                    <span className="block text-[12px] leading-snug text-ash">{k.hint}</span>
                  </span>
                </label>
              ))}
            </div>
          </fieldset>

          <label htmlFor="dismiss-reason" className={cn(labelClass, 'mt-4')}>
            {accepted ? 'Reason (required, 10 to 300 characters)' : 'Reason (optional)'}
          </label>
          <textarea
            id="dismiss-reason"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            maxLength={REASON_MAX}
            disabled={busy}
            required={accepted}
            rows={3}
            aria-describedby="dismiss-reason-hint"
            placeholder={
              accepted ? 'Why the risk is acceptable here' : 'Why it is fine here, e.g. a dev-only script'
            }
            className="min-h-[72px] w-full resize-y rounded-md border border-ash/40 bg-void px-3 py-2 text-[13px] text-ivory placeholder:text-ash disabled:opacity-60"
          />
          <div className="mt-1.5 flex items-center justify-between gap-3 text-[11px] text-ash">
            <span id="dismiss-reason-hint">
              {accepted
                ? 'Kept with the dismissal. Required so the next reader knows why the risk is accepted.'
                : 'Kept with the dismissal, so the next reader knows why.'}
            </span>
            <span aria-hidden className="shrink-0 tabular-nums">
              {reason.length}/{REASON_MAX}
            </span>
          </div>
          {accepted && (
            <p className="mt-2 text-[12px] text-ash">Expires in 30 days.</p>
          )}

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
            <Button
              type="submit"
              variant="primary"
              size="sm"
              loading={busy}
              disabled={!finding || !reasonOk}
            >
              {option.action}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}
