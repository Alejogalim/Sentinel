import type { ReactNode } from 'react'
import { cn } from '../../lib/utils'
import { Badge } from '../ui/badge'

export type ChipTone = 'gold' | 'verdigris' | 'amber' | 'ember' | 'muted'

const badgeTone = {
  gold: 'gold',
  verdigris: 'verdigris',
  amber: 'amber',
  ember: 'ember',
  muted: 'ash',
} as const

/**
 * The state of a card or panel, in a word. `corner` pins it flush into the
 * top-right corner of a bordered parent (the Apps card treatment); without it
 * the chip sits inline in a row.
 */
export function StatusChip({
  tone = 'muted',
  corner = false,
  className,
  children,
  title,
}: {
  tone?: ChipTone
  corner?: boolean
  className?: string
  children: ReactNode
  title?: string
}) {
  return (
    <Badge
      tone={badgeTone[tone]}
      title={title}
      className={cn(corner && 'absolute right-0 top-0 border-r-0 border-t-0 px-5 py-2.5', className)}
    >
      {children}
    </Badge>
  )
}
