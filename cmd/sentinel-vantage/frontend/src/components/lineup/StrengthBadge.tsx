import type { LineupStrength } from '../../lib/api'
import { Badge } from '../ui/badge'
import { strengthWord } from './format'

/** The strength, in one badge. Proof is the only ember on the screen. */
export function StrengthBadge({ strength, className }: { strength?: LineupStrength; className?: string }) {
  const { label, tone } = strengthWord(strength)
  return (
    <Badge tone={tone} className={className}>
      {label}
    </Badge>
  )
}
