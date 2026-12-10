import type { ReactNode } from 'react'
import { cn } from '../../lib/utils'

/** A divided list inside a panel: hairlines between rows, no boxes. */
export function PanelList({
  children,
  label,
  className,
}: {
  children: ReactNode
  label?: string
  className?: string
}) {
  return (
    <ul aria-label={label} className={cn('divide-y divide-seam/60 border-t border-seam/60', className)}>
      {children}
    </ul>
  )
}

/**
 * One row: lead marker, title with a mono meta line under it, and a chip or
 * actions on the right. Stacks under 640 px so nothing is squeezed.
 */
export function Row({
  title,
  meta,
  lead,
  aside,
  children,
  className,
}: {
  title: ReactNode
  meta?: ReactNode
  lead?: ReactNode
  aside?: ReactNode
  children?: ReactNode
  className?: string
}) {
  return (
    <li className={cn('flex flex-col gap-2 py-3.5 sm:flex-row sm:items-center sm:gap-4', className)}>
      {lead && <div className="shrink-0">{lead}</div>}
      <div className="min-w-0 flex-1">
        <div className="text-[13px] text-ivory">{title}</div>
        {meta && <div className="mt-0.5 break-words font-mono text-[11px] text-ash-dim">{meta}</div>}
        {children}
      </div>
      {aside && <div className="flex flex-wrap items-center gap-2 sm:shrink-0 sm:justify-end">{aside}</div>}
    </li>
  )
}
