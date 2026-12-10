import type { ReactNode } from 'react'
import { Check } from 'lucide-react'
import { cn } from '../../lib/utils'
import { enter, panelClass } from './Panel'

/**
 * One numbered step of a screen's flow (the Tripwire pattern every Fortify, Live and Copies tab uses): a marker, a title, one sentence, the
 * step's primary action (right from 768 px, below on a phone) and its own
 * content under a hairline. The heading is a real h2 so the outline reads as
 * three steps; the marker is decoration.
 */
export function Step({
  id,
  step,
  title,
  description,
  action,
  children,
  done,
}: {
  /** Stable prefix for the heading id, unique on the page (e.g. "tripwire-step"). */
  id: string
  step: number
  title: string
  description: string
  /** The one primary control for the step. */
  action?: ReactNode
  children?: ReactNode
  /** A quiet "done" marker: the step's work exists, not that it succeeded. */
  done?: boolean
}) {
  const e = enter(step - 1)
  return (
    <section
      aria-labelledby={`${id}-${step}`}
      className={cn(panelClass, e.className)}
      style={e.style}
    >
      <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between lg:gap-6">
        <div className="flex min-w-0 items-start gap-4">
          <span
            aria-hidden
            className={cn(
              'flex size-8 shrink-0 items-center justify-center border font-mono text-[13px] tabular-nums',
              done ? 'border-verdigris/60 text-verdigris' : 'border-gold/60 text-gold',
            )}
          >
            {done ? <Check className="size-4" strokeWidth={1.5} /> : step}
          </span>
          <div className="min-w-0">
            <h2 id={`${id}-${step}`} className="text-[15px] font-semibold text-ivory">
              {title}
            </h2>
            <p className="mt-1 max-w-[62ch] text-[13px] leading-[1.55] text-ash">{description}</p>
          </div>
        </div>
        {action && <div className="flex flex-wrap items-start gap-2 lg:shrink-0 lg:justify-end">{action}</div>}
      </div>
      {children && <div className="mt-5 border-t border-seam/60 pt-5">{children}</div>}
    </section>
  )
}
