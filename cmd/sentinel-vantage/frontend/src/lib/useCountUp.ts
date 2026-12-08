import { useEffect, useRef, useState } from 'react'

/**
 * Eases a number toward `target` over `ms` (ease-out cubic). Each change of
 * target counts from the value on screen at that moment, not from zero, so a
 * new scan picks up where the last animation left off. Returns the unrounded
 * value; callers round for display. With reduced motion the value jumps.
 */
export function useCountUp(target: number, ms = 700): number {
  const [value, setValue] = useState(() =>
    window.matchMedia('(prefers-reduced-motion: reduce)').matches ? target : 0,
  )
  const shown = useRef(value)

  useEffect(() => {
    const from = shown.current
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    if (from === target || ms <= 0 || reduced) {
      shown.current = target
      setValue(target)
      return
    }
    let frame = 0
    const start = performance.now()
    const tick = (now: number) => {
      const t = Math.min(1, (now - start) / ms)
      shown.current = t === 1 ? target : from + (target - from) * (1 - (1 - t) ** 3)
      setValue(shown.current)
      if (t < 1) frame = requestAnimationFrame(tick)
    }
    frame = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(frame)
  }, [target, ms])

  return value
}
