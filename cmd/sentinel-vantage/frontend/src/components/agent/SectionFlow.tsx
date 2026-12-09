import { Check } from 'lucide-react'
import { cn } from '../../lib/utils'

/** The five stages every section that changes code goes through. */
export type SectionStep = 'check' | 'plan' | 'apply' | 'verify' | 'result'

const STEPS: { key: SectionStep; label: string }[] = [
  { key: 'check', label: 'Check' },
  { key: 'plan', label: 'Plan' },
  { key: 'apply', label: 'Apply' },
  { key: 'verify', label: 'Verify' },
  { key: 'result', label: 'Result' },
]

/**
 * Check · Plan · Apply · Verify · Result, as one line. `done` holds the stages
 * that have finished (the current one may be in it too); the dots use the same
 * gold-for-done language as the Carbon run steps. Maze and Perimeter's agent
 * card show it above their content so every section reads the same way.
 */
export function SectionFlow({
  current,
  done,
  className,
}: {
  current: SectionStep
  done: readonly SectionStep[]
  className?: string
}) {
  return (
    <ol
      aria-label="Progress"
      className={cn('flex flex-wrap items-center gap-x-2 gap-y-2 text-[11px]', className)}
    >
      {STEPS.map((step, i) => {
        const isDone = done.includes(step.key)
        const isCurrent = step.key === current
        return (
          <li
            key={step.key}
            aria-current={isCurrent ? 'step' : undefined}
            aria-label={`${step.label}${isDone ? ', done' : isCurrent ? ', current step' : ''}`}
            className="flex items-center gap-2"
          >
            <span
              aria-hidden
              className={cn(
                'flex size-4 shrink-0 items-center justify-center rounded-full border font-mono text-[9px] leading-none',
                isDone
                  ? 'border-gold/50 bg-gold/15 text-gold'
                  : isCurrent
                    ? 'border-gold text-gold'
                    : 'border-seam text-ash-dim',
              )}
            >
              {isDone ? (
                <Check className="size-2.5" strokeWidth={2.5} />
              ) : (
                <span>{i + 1}</span>
              )}
            </span>
            <span
              aria-hidden
              className={cn(
                'uppercase tracking-[0.12em]',
                isDone ? 'text-gold' : isCurrent ? 'font-medium text-ivory' : 'text-ash-dim',
              )}
            >
              {step.label}
            </span>
            {i < STEPS.length - 1 && (
              <span
                aria-hidden
                className={cn('h-px w-3 shrink-0 sm:w-4', isDone ? 'bg-gold/40' : 'bg-seam')}
              />
            )}
          </li>
        )
      })}
    </ol>
  )
}
