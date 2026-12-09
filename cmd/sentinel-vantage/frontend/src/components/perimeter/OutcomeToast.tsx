import { useEffect, useRef } from 'react'

const LIFETIME_MS = 9000

/**
 * The live outcome notice. Clicking it opens the client's drawer, which is what
 * an alert is for: the sentence says what happened, the drawer shows the evidence.
 * The same wording class as the desktop notification.
 */
export function OutcomeToast({
  text,
  onOpen,
  onDismiss,
}: {
  text: string
  onOpen: () => void
  onDismiss: () => void
}) {
  const dismiss = useRef(onDismiss)
  dismiss.current = onDismiss
  useEffect(() => {
    const timer = window.setTimeout(() => dismiss.current(), LIFETIME_MS)
    return () => window.clearTimeout(timer)
  }, [])

  return (
    <div
      role="status"
      aria-live="polite"
      className="fixed bottom-6 right-6 z-50 w-[min(380px,calc(100vw-3rem))]"
    >
      <div className="flex items-start gap-2 rounded-md border border-seam border-l-2 border-l-ember bg-raised px-3 py-2.5 shadow-lg">
        <button
          type="button"
          onClick={onOpen}
          className="min-w-0 flex-1 text-left text-[13px] leading-[1.5] text-ivory"
        >
          {text}
          <span className="mt-1 block text-[11px] text-gold">Open the client</span>
        </button>
        <button
          type="button"
          aria-label="Dismiss notification"
          onClick={onDismiss}
          className="min-h-6 shrink-0 px-1 text-ash hover:text-ivory"
        >
          ×
        </button>
      </div>
    </div>
  )
}
