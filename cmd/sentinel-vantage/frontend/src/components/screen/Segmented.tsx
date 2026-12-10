import { cn } from '../../lib/utils'

/**
 * A row of exclusive choices (a window, a filter). Each one is a button with
 * aria-pressed, 40 px tall on touch screens and 32 px from 768 px up.
 */
export function Segmented<T extends string>({
  value,
  options,
  onChange,
  label,
  className,
}: {
  value: T
  options: readonly (T | { value: T; label: string })[]
  onChange: (next: T) => void
  label: string
  className?: string
}) {
  return (
    <div role="group" aria-label={label} className={cn('flex flex-wrap gap-1', className)}>
      {options.map((o) => {
        const v = typeof o === 'string' ? o : o.value
        const text = typeof o === 'string' ? o : o.label
        const on = value === v
        return (
          <button
            key={v}
            type="button"
            aria-pressed={on}
            onClick={() => onChange(v)}
            className={cn(
              'h-10 border px-3 text-[12px] transition-colors md:h-8',
              on ? 'border-gold/60 text-ivory' : 'border-seam text-ash hover:border-gold/40 hover:text-ivory',
            )}
          >
            {text}
          </button>
        )
      })}
    </div>
  )
}
