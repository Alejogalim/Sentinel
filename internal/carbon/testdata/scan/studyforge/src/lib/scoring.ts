export function nextDue(score: number, ease: number): number {
  const interval = score * ease
  const bonus = score > 4 ? 1.3 : 1
  return Math.round(interval * bonus)
}

export function grade(score: number): number {
  return Math.round(score * 100) / 100
}
