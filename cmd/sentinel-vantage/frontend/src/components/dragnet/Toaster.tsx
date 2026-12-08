import { AnimatePresence, motion, useReducedMotion } from 'motion/react'
import { useEffect } from 'react'

export type Toast = { id: number; text: string; tone: 'ok' | 'error' }

const LIFETIME_MS = 6000

/** Bottom-right notices. Each one leaves after a few seconds or when dismissed. */
export function Toaster({ toasts, onDismiss }: { toasts: Toast[]; onDismiss: (id: number) => void }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="pointer-events-none fixed right-6 bottom-6 z-50 flex w-[min(360px,calc(100vw-3rem))] flex-col gap-2"
    >
      <AnimatePresence initial={false}>
        {toasts.map((t) => (
          <ToastItem key={t.id} toast={t} onDismiss={onDismiss} />
        ))}
      </AnimatePresence>
    </div>
  )
}

function ToastItem({ toast, onDismiss }: { toast: Toast; onDismiss: (id: number) => void }) {
  const reduce = useReducedMotion()

  useEffect(() => {
    const timer = window.setTimeout(() => onDismiss(toast.id), LIFETIME_MS)
    return () => window.clearTimeout(timer)
  }, [toast.id, onDismiss])

  return (
    <motion.div
      initial={reduce ? false : { opacity: 0, x: 16 }}
      animate={{ opacity: 1, x: 0 }}
      exit={reduce ? { opacity: 0 } : { opacity: 0, x: 16 }}
      transition={{ duration: reduce ? 0 : 0.18, ease: 'easeOut' }}
      className={
        'pointer-events-auto flex items-start gap-3 rounded-md border border-line border-l-2 bg-raised px-4 py-3 text-[13px] text-ivory shadow-lg ' +
        (toast.tone === 'ok' ? 'border-l-verdigris' : 'border-l-ember')
      }
    >
      <p className="min-w-0 flex-1 leading-[1.5]">{toast.text}</p>
      <button
        type="button"
        aria-label="Dismiss notification"
        onClick={() => onDismiss(toast.id)}
        className="shrink-0 text-ash hover:text-ivory"
      >
        ×
      </button>
    </motion.div>
  )
}
