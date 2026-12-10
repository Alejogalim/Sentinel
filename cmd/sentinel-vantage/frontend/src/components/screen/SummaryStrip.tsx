import type { ReactNode } from 'react'
import { cn } from '../../lib/utils'

export type StripTone = 'ivory' | 'gold' | 'verdigris' | 'amber' | 'ember'

const valueTone: Record<StripTone, string> = {
  ivory: 'text-ivory',
  gold: 'text-gold',
  verdigris: 'text-verdigris',
  amber: 'text-amber',
  ember: 'text-ember',
}

export type StripItem = {
  label: string
  /** Use `—` when the number was not measured; never a guess. */
  value: ReactNode
  tone?: StripTone
  /** A text colour class that overrides `tone`, for a band colour that is already a class. */
  valueClass?: string
  /** One short line under the number. */
  hint?: string
  /** With `onSelect` the cell is a filter button; `active` is its pressed state. */
  onSelect?: () => void
  active?: boolean
}

/**
 * The summary strip every tab opens with: 2 to 4 cells, each with a thin top
 * rule (gold on the active one), an uppercase label and a big mono number.
 * Wraps to two columns under 640 px. Apps drives it as a filter row; the other
 * tabs show it read-only, with the first cell as the active rule.
 */
export function SummaryStrip({
  items,
  label = 'Summary',
  className,
}: {
  items: StripItem[]
  label?: string
  className?: string
}) {
  const interactive = items.some((i) => i.onSelect)
  const cols =
    items.length >= 4 ? 'grid-cols-2 md:grid-cols-4' : items.length === 2 ? 'grid-cols-2' : 'grid-cols-2 sm:grid-cols-3'
  return (
    <div role="group" aria-label={label} className={cn('grid gap-4', cols, className)}>
      {items.map((item, i) => {
        const on = interactive ? Boolean(item.active) : i === 0
        const cell = cn(
          'min-w-0 border-t p-4 text-left transition-colors sm:p-6',
          'max-sm:last:odd:col-span-2',
          on ? 'border-gold' : 'border-gold/50',
          item.onSelect && !on && 'hover:border-gold/80',
        )
        const body = (
          <>
            <div className="text-[11px] uppercase tracking-[0.08em] text-ash-dim">{item.label}</div>
            <div
              className={cn(
                'mt-1.5 truncate font-mono text-[22px] leading-none tabular-nums sm:text-[26px]',
                item.valueClass ?? valueTone[item.tone ?? 'ivory'],
              )}
            >
              {item.value}
            </div>
            {item.hint && <div className="mt-2 truncate text-[11px] text-ash">{item.hint}</div>}
          </>
        )
        return item.onSelect ? (
          <button key={item.label} type="button" aria-pressed={item.active} onClick={item.onSelect} className={cell}>
            {body}
          </button>
        ) : (
          <div key={item.label} className={cell}>
            {body}
          </div>
        )
      })}
    </div>
  )
}
