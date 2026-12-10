import type { ReactNode } from 'react'
import { cn } from '../../lib/utils'

type Tone = 'neutral' | 'verdigris' | 'amber' | 'ember'

const tones: Record<Tone, string> = {
  neutral: 'border-seam text-ash',
  verdigris: 'border-verdigris/40 text-verdigris',
  amber: 'border-amber/40 text-amber',
  ember: 'border-ember/40 text-ember',
}

export const calloutClass = (tone: Tone = 'neutral') =>
  cn('border px-4 py-3 text-[13px] leading-[1.55]', tones[tone])

/**
 * An inline notice: a full 1 px border, transparent, one sentence. A role of
 * `alert` or `status` is the caller's choice so announcements stay as they were.
 */
export function Callout({
  tone = 'neutral',
  role,
  children,
  className,
  ...rest
}: {
  tone?: Tone
  role?: 'alert' | 'status'
  children: ReactNode
  className?: string
} & Omit<React.HTMLAttributes<HTMLDivElement>, 'role' | 'className'>) {
  return (
    <div role={role} className={cn(calloutClass(tone), className)} {...rest}>
      {children}
    </div>
  )
}
