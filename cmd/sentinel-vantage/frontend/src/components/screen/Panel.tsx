import { useId, type CSSProperties, type ReactNode, type Ref } from 'react'
import { cn } from '../../lib/utils'
import { StatusChip, type ChipTone } from './StatusChip'

/** The Apps card treatment for a section: 1 px seam border, transparent so the stars show. */
export const panelClass =
  'relative border border-seam bg-transparent p-5 shadow-[inset_0_1px_0_rgba(239,232,216,0.05)] transition-colors hover:border-ash-dim/50 sm:p-6 lg:p-7'

/** A staggered entrance (index 0..3). Disabled under prefers-reduced-motion in styles.css. */
export function enter(index = 0): { className: string; style: CSSProperties } {
  return { className: 'panel-in', style: { '--i': Math.min(index, 3) } as CSSProperties }
}

/**
 * The screen column: 24 px between panels on mobile, 40 px from 768 px up.
 * Every tab is one of these, opening with its SummaryStrip.
 */
export function Screen({
  children,
  label,
  className,
}: {
  children: ReactNode
  /** Names the region when the tab has no visible heading of its own. */
  label?: string
  className?: string
}) {
  return (
    <div
      role={label ? 'region' : undefined}
      aria-label={label}
      className={cn('flex min-w-0 flex-col gap-6 md:gap-10', className)}
    >
      {children}
    </div>
  )
}

/**
 * One section of a screen. Title and one line of description on the left,
 * actions on the right from 768 px (below on mobile), an optional state chip
 * pinned in the corner. Inner grouping uses hairlines and spacing, never a
 * second box.
 */
export function Panel({
  title,
  description,
  chip,
  chipTone,
  actions,
  children,
  index = 0,
  className,
  bodyClassName,
  headingId,
  headingRef,
  label,
}: {
  title?: ReactNode
  description?: ReactNode
  chip?: ReactNode
  chipTone?: ChipTone
  actions?: ReactNode
  children?: ReactNode
  index?: number
  className?: string
  bodyClassName?: string
  /** Pass an id when an existing test or label points at the heading. */
  headingId?: string
  /** Lets a screen move focus to the heading after an action removes what had it. */
  headingRef?: Ref<HTMLHeadingElement>
  /** Accessible name when there is no `title`. */
  label?: string
}) {
  const autoId = useId()
  const id = headingId ?? autoId
  const e = enter(index)
  const hasHead = Boolean(title || description || actions)
  return (
    <section
      aria-labelledby={title ? id : undefined}
      aria-label={title ? undefined : label}
      className={cn(panelClass, e.className, className)}
      style={e.style}
    >
      {chip && (
        <StatusChip corner tone={chipTone}>
          {chip}
        </StatusChip>
      )}
      {hasHead && (
        <header
          className={cn(
            'mb-5 flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between lg:gap-6',
            !children && 'mb-0',
          )}
        >
          <div className={cn('min-w-0 max-w-[68ch]', chip && 'pr-24')}>
            {title && (
              <h2
                id={id}
                ref={headingRef}
                tabIndex={headingRef ? -1 : undefined}
                className="text-[15px] font-semibold text-ivory outline-none"
              >
                {title}
              </h2>
            )}
            {description && <p className="mt-1 text-[13px] leading-[1.55] text-ash">{description}</p>}
          </div>
          {actions && (
            <div
              className={cn(
                'flex flex-wrap items-start gap-2 lg:shrink-0 lg:justify-end',
                chip && 'lg:mt-8',
              )}
            >
              {actions}
            </div>
          )}
        </header>
      )}
      <div className={bodyClassName}>{children}</div>
    </section>
  )
}
