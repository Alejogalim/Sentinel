/** The core reports a hardening score: 100 = nothing found, 0 = everything
    found (internal/dragnet/finding.go). Copyability is its complement, so the
    UI number reads the way the word does: high = easy to clone. */
export function copyabilityOf(hardening: number): number {
  return Math.max(0, Math.min(100, 100 - hardening))
}

export type CopyabilityBand = {
  label: string
  /** Text colour for the number. */
  tone: string
  /** Fill colour for the rail. */
  bar: string
}

export function copyabilityBand(value: number): CopyabilityBand {
  if (value >= 80) return { label: 'Wide open', tone: 'text-ember', bar: 'bg-ember' }
  if (value >= 50) return { label: 'Exposed', tone: 'text-gold', bar: 'bg-gold' }
  if (value >= 20) return { label: 'Hard to copy', tone: 'text-verdigris', bar: 'bg-verdigris' }
  return { label: 'Locked down', tone: 'text-verdigris', bar: 'bg-verdigris' }
}
