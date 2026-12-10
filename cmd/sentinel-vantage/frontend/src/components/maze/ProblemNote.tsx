import type { ReactNode } from 'react'
import { ChevronDown } from 'lucide-react'
import { cn } from '../../lib/utils'

/** The core's raw words, never the headline: one disclosure, no stack in the page. */
export function TechnicalDetails({
  label = 'Technical details',
  children,
}: {
  label?: string
  children: ReactNode
}) {
  return (
    <details className="group mt-1.5">
      <summary className="flex w-fit cursor-pointer list-none items-center gap-1 text-[11px] text-ash hover:text-ivory [&::-webkit-details-marker]:hidden">
        <ChevronDown
          className="size-3 transition-transform group-open:rotate-180"
          strokeWidth={1.5}
          aria-hidden
        />
        {label}
      </summary>
      <div className="mt-1.5 break-words font-mono text-[11px] leading-relaxed text-ash/90">
        {children}
      </div>
    </details>
  )
}

/**
 * A failure as one plain sentence, with the core's words behind the disclosure.
 * `tone` is ember only for a real attack or leak; a blocked publish is gold.
 */
export function ProblemNote({
  message,
  hint,
  detail,
  tone = 'gold',
  className,
  children,
}: {
  message: string
  hint?: string
  detail?: string
  tone?: 'gold' | 'ember' | 'seam'
  className?: string
  children?: React.ReactNode
}) {
  return (
    <div
      role="alert"
      className={cn(
        'border px-4 py-3',
        tone === 'ember' ? 'border-ember/40' : tone === 'gold' ? 'border-gold/40' : 'border-seam',
        className,
      )}
    >
      <p className={cn('text-sm', tone === 'ember' ? 'text-ember' : 'text-ivory')}>{message}</p>
      {hint && <p className="mt-1 text-[12px] leading-relaxed text-ash">{hint}</p>}
      {children}
      {detail && <TechnicalDetails>{detail}</TechnicalDetails>}
    </div>
  )
}
