import { cn } from '../lib/utils'

export type WizardStep = 1 | 2 | 3

export const wizardSteps: { id: WizardStep; label: string }[] = [
  { id: 1, label: 'Add app' },
  { id: 2, label: 'Scan' },
  { id: 3, label: 'Protect' },
]

/**
 * The three steps, announced as a list. The current step carries
 * aria-current="step" so a screen reader can say "current" without the number
 * styling being the only signal. Completed steps get a word, not just a tick.
 */
export function WizardProgress({ current }: { current: WizardStep }) {
  return (
    <nav aria-label="Setup progress" className="mb-7">
      <ol className="flex flex-wrap items-center gap-x-2 gap-y-2">
        {wizardSteps.map((step, i) => {
          const done = step.id < current
          const active = step.id === current
          return (
            <li
              key={step.id}
              aria-current={active ? 'step' : undefined}
              className="flex items-center gap-2"
            >
              <span
                className={cn(
                  'flex size-6 items-center justify-center rounded-full border text-[11px] font-semibold',
                  active && 'border-gold bg-gold text-black',
                  done && 'border-verdigris/60 text-verdigris',
                  !active && !done && 'border-seam text-ash',
                )}
                aria-hidden
              >
                {done ? '✓' : step.id}
              </span>
              <span
                className={cn(
                  'text-xs',
                  active ? 'font-medium text-ivory' : done ? 'text-verdigris' : 'text-ash',
                )}
              >
                {step.label}
                {done && <span className="sr-only"> (done)</span>}
                {active && <span className="sr-only"> (current step)</span>}
              </span>
              {i < wizardSteps.length - 1 && (
                <span aria-hidden className="mx-1 h-px w-6 bg-seam" />
              )}
            </li>
          )
        })}
      </ol>
    </nav>
  )
}
