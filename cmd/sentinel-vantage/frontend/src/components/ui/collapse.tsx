import { AnimatePresence, motion, useReducedMotion } from 'motion/react'
import { useId, useState, type ReactNode } from 'react'
import { cn } from '../../lib/utils'

/** The dialog's curve, so every opening in the app moves the same way. */
const EASE: [number, number, number, number] = [0.22, 1, 0.36, 1]

/**
 * Height animation for content that opens and closes. Native `<details>` cannot
 * animate its exit in WebKit, so controlled disclosures use this instead.
 * Content is unmounted when closed, which keeps its links and buttons out of
 * the tab order; with reduced motion it only fades, never resizes.
 */
export function Collapse({
  open,
  children,
  className,
  id,
}: {
  open: boolean
  children: ReactNode
  className?: string
  /** Links the toggle's aria-controls to the animated region. */
  id?: string
}) {
  const reduce = useReducedMotion()
  return (
    <AnimatePresence initial={false}>
      {open && (
        <motion.div
          id={id}
          key="content"
          initial={reduce ? { opacity: 0 } : { height: 0, opacity: 0 }}
          animate={reduce ? { opacity: 1 } : { height: 'auto', opacity: 1 }}
          exit={reduce ? { opacity: 0 } : { height: 0, opacity: 0 }}
          transition={{ duration: reduce ? 0 : 0.22, ease: EASE }}
          className={cn('overflow-hidden', className)}
        >
          {children}
        </motion.div>
      )}
    </AnimatePresence>
  )
}

/**
 * A small text disclosure: the summary is the control, the children glide under
 * it. Used for "How this works" and "Show full", which used native details.
 */
export function Disclosure({
  summary,
  children,
  className,
  contentClassName,
  summaryClassName,
  defaultOpen = false,
}: {
  summary: ReactNode
  children: ReactNode
  className?: string
  contentClassName?: string
  summaryClassName?: string
  defaultOpen?: boolean
}) {
  const [open, setOpen] = useState(defaultOpen)
  const contentId = useId()
  return (
    <div className={className}>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={contentId}
        onClick={() => setOpen((v) => !v)}
        className={cn(
          'cursor-pointer text-left text-[11px] text-ash transition-colors hover:text-ivory focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold',
          summaryClassName,
        )}
      >
        {summary}
      </button>
      <Collapse open={open} id={contentId} className={contentClassName}>
        {children}
      </Collapse>
    </div>
  )
}
