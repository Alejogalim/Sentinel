import type { ReactNode } from 'react'
import { cn } from '../../lib/utils'
import { panelClass } from './Panel'

/**
 * The Apps "No apps yet" treatment: a centred title, one sentence, one action.
 * `bare` drops the border for use inside a panel.
 */
export function EmptyState({
  title,
  children,
  action,
  bare = false,
  className,
}: {
  title: ReactNode
  children?: ReactNode
  action?: ReactNode
  bare?: boolean
  className?: string
}) {
  return (
    <div className={cn(bare ? 'py-10' : cn(panelClass, 'py-14'), 'text-center', className)}>
      <h2 className="text-[15px] font-semibold text-ivory">{title}</h2>
      {children && <div className="mx-auto mt-2 max-w-[56ch] text-[13px] leading-[1.55] text-ash">{children}</div>}
      {action && <div className="mt-5">{action}</div>}
    </div>
  )
}
