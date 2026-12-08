import { useCallback, useEffect, useRef, useState } from 'react'
import { api, type PendingRotation } from '../../lib/api'
import { Badge } from '../ui/badge'
import { Button } from '../ui/button'

/** A core built before the rotation routes answers 404 (or 501 while unfinished). */
function isMissingRoute(e: unknown): boolean {
  const status = (e as { status?: number } | null)?.status
  return status === 404 || status === 501
}

function problemOf(e: unknown): string {
  if (isMissingRoute(e)) {
    return 'This core build has no rotation route yet. Restart Sentinel (make stop, then make dev).'
  }
  const message = (e as { message?: string } | null)?.message?.trim()
  return message || 'The core did not answer.'
}

/**
 * Secrets the app has ever had in its scans that nobody has marked rotated.
 * Removing a key from the code does not stop it working, so only a person
 * marks one rotated, here, after revoking it at the provider. Hidden when
 * nothing is pending or the core predates the routes.
 */
export function RotationPanel({
  appId,
  enabled,
  reportStamp,
  onToast,
}: {
  appId: number
  /** False while the core is offline: nothing is read. */
  enabled: boolean
  /** Changes after each scan, apply-all or agent run; a new value re-reads the list. */
  reportStamp: string | null
  onToast: (text: string, tone?: 'ok' | 'error') => void
}) {
  const [pending, setPending] = useState<PendingRotation[]>([])
  const [loadError, setLoadError] = useState<string | null>(null)
  const [missing, setMissing] = useState(false)
  const [confirming, setConfirming] = useState<string | null>(null)
  const [marking, setMarking] = useState<string | null>(null)
  const [markError, setMarkError] = useState<string | null>(null)
  const headingRef = useRef<HTMLHeadingElement>(null)
  /** The "I rotated it" buttons, so Cancel can hand focus back to the one that opened it. */
  const triggers = useRef(new Map<string, HTMLButtonElement>())
  // Drops responses that arrive after a newer load started (or after unmount).
  const seq = useRef(0)

  const load = useCallback(() => {
    const mine = ++seq.current
    api.dragnetRotations(appId).then(
      (r) => {
        if (mine !== seq.current) return
        setMissing(false)
        setPending(r.pending ?? [])
        setLoadError(null)
      },
      (e: unknown) => {
        if (mine !== seq.current) return
        if (isMissingRoute(e)) {
          setMissing(true)
          return
        }
        setLoadError(problemOf(e))
      },
    )
  }, [appId])

  useEffect(() => {
    if (!enabled) return
    load()
    return () => {
      seq.current++
    }
  }, [enabled, load, reportStamp])

  async function markRotated(p: PendingRotation, kind: 'rotated' | 'not_a_secret' = 'rotated') {
    if (marking) return
    setMarking(p.fingerprint)
    setMarkError(null)
    try {
      await api.dragnetRotated(appId, p.fingerprint, kind)
      setConfirming(null)
      onToast(kind === 'rotated' ? 'Marked as rotated.' : 'Removed from the list.')
      headingRef.current?.focus()
      load()
    } catch (e) {
      setMarkError(problemOf(e))
    } finally {
      setMarking(null)
    }
  }

  function cancel(fingerprint: string) {
    setConfirming(null)
    window.requestAnimationFrame(() => triggers.current.get(fingerprint)?.focus())
  }

  if (!enabled || missing || (pending.length === 0 && loadError === null)) return null

  return (
    <section aria-labelledby="rotation-heading" className="rounded-[10px] border border-seam bg-basalt px-5 py-4">
      <h2
        id="rotation-heading"
        ref={headingRef}
        tabIndex={-1}
        className="text-[14px] font-semibold tracking-wide text-ivory outline-none"
      >
        Keys to rotate
        {pending.length > 0 && <span className="ml-2 font-normal tabular-nums text-ash">({pending.length})</span>}
      </h2>
      <p className="mt-1 text-[13px] leading-[1.55] text-ash">
        Removing a key from the code does not stop it working. Revoke it in the provider, then mark it rotated.
      </p>

      {loadError !== null && (
        <p role="alert" className="mt-3 text-[13px] text-ember">
          {loadError}
        </p>
      )}

      {markError !== null && (
        <p role="alert" className="mt-3 text-[13px] text-ember">
          {markError}
        </p>
      )}

      {pending.length > 0 && (
        <ul className="mt-4 divide-y divide-seam/60">
          {pending.map((p) => {
            const inCode = p.fixedAt === ''
            const asking = confirming === p.fingerprint
            const busy = marking === p.fingerprint
            return (
              <li key={p.fingerprint} className="flex flex-col gap-2 py-4 first:pt-0 last:pb-0">
                <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
                  <div className="flex min-w-0 flex-wrap items-center gap-2 text-[13px] text-ivory">
                    <span>{p.rule}</span>
                    {inCode ? (
                      <Badge tone="ember" className="px-1.5 py-0.5 text-[10px]">
                        Still in your code
                      </Badge>
                    ) : (
                      <Badge tone="ash" className="px-1.5 py-0.5 text-[10px]">
                        Removed from code, still valid until you revoke it
                      </Badge>
                    )}
                  </div>

                  {asking ? (
                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        type="button"
                        variant="primary"
                        size="sm"
                        autoFocus
                        loading={busy}
                        disabled={marking !== null && !busy}
                        onClick={() => void markRotated(p)}
                      >
                        Yes, I revoked it
                        <span className="sr-only"> {p.rule}</span>
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        disabled={marking !== null}
                        onClick={() => cancel(p.fingerprint)}
                      >
                        Cancel
                        <span className="sr-only"> {p.rule}</span>
                      </Button>
                    </div>
                  ) : (
                    <div className="flex flex-wrap items-center gap-2">
                      {!inCode && (
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          disabled={marking !== null}
                          title="The scanner reported a value that was never a credential (for example a reference to an environment variable), and no scan reports it any more."
                          onClick={() => void markRotated(p, 'not_a_secret')}
                        >
                          Never a real key
                          <span className="sr-only"> {p.rule}</span>
                        </Button>
                      )}
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        disabled={marking !== null}
                        ref={(el) => {
                          if (el) triggers.current.set(p.fingerprint, el)
                          else triggers.current.delete(p.fingerprint)
                        }}
                        onClick={() => setConfirming(p.fingerprint)}
                      >
                        I rotated it
                        <span className="sr-only"> {p.rule}</span>
                      </Button>
                    </div>
                  )}
                </div>

                {p.file !== '' && <p className="break-all font-mono text-[11px] text-ash">{p.file}</p>}
                <p
                  title={p.evidence}
                  className="max-h-20 overflow-hidden break-all rounded bg-void px-3 py-2 font-mono text-[11px] text-ivory/90"
                >
                  {p.evidence}
                </p>
              </li>
            )
          })}
        </ul>
      )}
    </section>
  )
}
