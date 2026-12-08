import type { ReactNode } from 'react'
import { cn } from '../../lib/utils'

/**
 * One numbered step of the Tripwire flow: a number, a title, one sentence, one
 * primary action on the right, and the step's own content below. The heading is
 * a real h2 so the screen's outline reads as three steps.
 */
export function StepCard({
  step,
  title,
  description,
  action,
  children,
  done,
}: {
  step: number
  title: string
  description: string
  /** The one primary control for the step. */
  action?: ReactNode
  children?: ReactNode
  /** A quiet "done" marker: the step's work exists, not that it succeeded. */
  done?: boolean
}) {
  return (
    <section aria-labelledby={`tripwire-step-${step}`} className="border bg-transparent p-8 shadow-[inset_0_1px_0_rgba(239,232,216,0.05)]">
      <div className="mb-3 flex items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <span
            aria-hidden
            className={cn(
              'mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full border text-[11px] font-semibold',
              done ? 'border-verdigris/60 text-verdigris' : 'border-gold/60 text-gold',
            )}
          >
            {done ? '✓' : step}
          </span>
          <div>
            <h2 id={`tripwire-step-${step}`} className="text-sm font-semibold tracking-wide text-ivory">
              {title}
            </h2>
            <p className="mt-1 max-w-[60ch] text-xs leading-relaxed text-ash">{description}</p>
          </div>
        </div>
        {action && <div className="flex shrink-0 flex-wrap items-center justify-end gap-2">{action}</div>}
      </div>
      {children}
    </section>
  )
}
